use anyhow::{bail, Context, Result};
use aya::maps::{HashMap as BpfHashMap, Map, MapData};
use aya::Pod;
use clap::Parser;
use nix::unistd::Uid;
use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::Duration;

#[repr(C)]
#[derive(Copy, Clone, Debug)]
struct AuthValue {
    vlan_id: u16,
    state: u8,    // 1=accept, 0=reject
    applied: u8,  // userspace flips to 1 after enforcement
    ifindex: u32, // access port (from EAP/identity logic)
    last_seen_ns: u64,
}
unsafe impl Pod for AuthValue {}

#[derive(Parser, Debug)]
#[command(name = "xdp_user")]
struct Args {
    /// Linux bridge name
    #[arg(long, default_value = "br0")]
    bridge: String,

    /// VLAN→iface mapping, e.g. "32:eth1,95:eth2"
    #[arg(long, value_parser = parse_vlan_map)]
    vlan_map: HashMap<u16, String>,

    /// Pinned BPF map path from xdp_radius.c
    #[arg(long, default_value = "/sys/fs/bpf/auth_map")]
    map_path: String,

    /// Interface towards the gateway
    #[arg(long, default_value = "eth0")]
    gateway_iface: String,

    /// Hostapd configuration file
    #[arg(long, default_value = "/etc/hostapd/hostapd.conf")]
    hostapd_conf: String,

    /// Whether to reset ebtables
    #[arg(long, default_value_t = false)]
    reset_ebtables: bool,

    /// Polling interval in ms
    #[arg(long, default_value_t = 200)]
    interval_ms: u64,
}

fn parse_vlan_map(s: &str) -> std::result::Result<HashMap<u16, String>, String> {
    let mut m = HashMap::new();

    if s.trim().is_empty() {
        return Err("vlan_map cannot be empty".into());
    }

    for part in s.split(',') {
        let (k, v) = part
            .split_once(':')
            .ok_or_else(|| format!("invalid vlan_map item: {}", part))?;

        let vid: u16 = k
            .parse()
            .map_err(|_| format!("invalid vlan id in vlan_map item: {}", part))?;

        if v.is_empty() {
            return Err(format!("invalid iface in vlan_map item: {}", part));
        }

        m.insert(vid, v.to_string());
    }

    Ok(m)
}

fn run(cmd: &str, args: &[&str]) -> Result<()> {
    let st = Command::new(cmd)
        .args(args)
        .status()
        .with_context(|| format!("spawn failed: {} {:?}", cmd, args))?;

    if !st.success() {
        bail!("command failed: {} {:?}", cmd, args);
    }

    Ok(())
}

fn ensure_bridge_vlan_filtering(bridge: &str) -> Result<()> {
    run(
        "ip",
        &[
            "link",
            "set",
            "dev",
            bridge,
            "type",
            "bridge",
            "vlan_filtering",
            "1",
        ],
    )
    .or(Ok(()))
}

fn ensure_port_pvid(iface: &str, vid: u16) -> Result<()> {
    // Remove existing vid (best-effort), then add as PVID untagged
    let _ = run(
        "bridge",
        &["vlan", "del", "dev", iface, "vid", &vid.to_string()],
    );
    run(
        "bridge",
        &[
            "vlan",
            "add",
            "dev",
            iface,
            "vid",
            &vid.to_string(),
            "pvid",
            "untagged",
        ],
    )
}

fn remove_port_vid(iface: &str, vid: u16) -> Result<()> {
    run(
        "bridge",
        &["vlan", "del", "dev", iface, "vid", &vid.to_string()],
    )
    .or(Ok(()))
}

fn mac_string(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn enable_eapol_forwarding(bridge_iface: &str) -> Result<()> {
    let p = format!("/sys/class/net/{}/bridge/group_fwd_mask", bridge_iface);
    std::fs::write(&p, b"8").with_context(|| format!("write {}", p))?;
    Ok(())
}

fn ensure_ebtables_base(gateway_iface: &str) -> Result<()> {
    // Configure the default ACL policies.
    // The switch will drop all forwarding frames unless explicitly allowed by a defined rule.
    run("ebtables", &["-F"])?;
    run("ebtables", &["-P", "FORWARD", "DROP"])?;
    run("ebtables", &["-P", "INPUT", "ACCEPT"])?;
    run("ebtables", &["-P", "OUTPUT", "ACCEPT"])?;

    // The port towards the gateway is enabled
    run(
        "ebtables",
        &["-A", "FORWARD", "-i", gateway_iface, "-j", "ACCEPT"],
    )?;
    Ok(())
}

fn allow_mac_on_iface(mac: &[u8; 6], iface: &str) -> Result<()> {
    let macs = mac_string(unsafe { &*(mac as *const _ as *const [u8; 6]) });

    // Ingress: allow frames entering bridge from iface with source MAC
    let _ = run(
        "ebtables",
        &["-D", "FORWARD", "-i", iface, "-s", &macs, "-j", "ACCEPT"],
    );
    run(
        "ebtables",
        &["-A", "FORWARD", "-i", iface, "-s", &macs, "-j", "ACCEPT"],
    )?;

    // Egress: allow frames leaving bridge to iface with destination MAC
    let _ = run(
        "ebtables",
        &["-D", "FORWARD", "-o", iface, "-d", &macs, "-j", "ACCEPT"],
    );
    run(
        "ebtables",
        &["-A", "FORWARD", "-o", iface, "-d", &macs, "-j", "ACCEPT"],
    )?;

    Ok(())
}

fn revoke_mac_on_iface(mac: &[u8; 6], iface: &str) -> Result<()> {
    let macs = mac_string(unsafe { &*(mac as *const _ as *const [u8; 6]) });

    // Remove both directions
    let _ = run(
        "ebtables",
        &["-D", "FORWARD", "-i", iface, "-s", &macs, "-j", "ACCEPT"],
    );
    let _ = run(
        "ebtables",
        &["-D", "FORWARD", "-o", iface, "-d", &macs, "-j", "ACCEPT"],
    );
    Ok(())
}

fn start_hostapd(conf: &str) -> Result<()> {
    run("hostapd", &["-B", conf])?;
    Ok(())
}

fn main() -> Result<()> {
    if !Uid::current().is_root() {
        bail!("run as root");
    }
    let args = Args::parse();

    // VLAN filtering on bridge
    ensure_bridge_vlan_filtering(&args.bridge)?;

    // Ensure ebtables base rules are in place
    if args.reset_ebtables {
        ensure_ebtables_base(&args.gateway_iface)?;
    }

    // Enable EAPOL forwarding
    enable_eapol_forwarding(&args.bridge)?;

    // Start hostapd
    start_hostapd(&args.hostapd_conf)?;

    if !Path::new(&args.map_path).exists() {
        bail!("map not found: {}", args.map_path);
    }

    // Open pinned map written by xdp_radius.c
    let md = MapData::from_pin(&args.map_path).context("open pinned auth_map")?;
    let mut map: BpfHashMap<_, [u8; 6], AuthValue> =
        BpfHashMap::try_from(Map::HashMap(md)).context("cast to HashMap")?;

    loop {
        let mut to_update: Vec<([u8; 6], AuthValue)> = Vec::new();

        for item in map.iter() {
            let (mac_key, mut val) = match item {
                Ok((k, v)) => (k, v),
                Err(_) => continue,
            };

            let Some(iface) = args.vlan_map.get(&val.vlan_id) else {
                continue;
            };
            let macs = mac_string(&mac_key);

            if val.state == 1 && val.applied == 0 {
                ensure_port_pvid(iface, val.vlan_id)
                    .with_context(|| format!("set pvid {} on {}", val.vlan_id, iface))?;
                allow_mac_on_iface(&mac_key, iface)
                    .with_context(|| format!("allow {} on {}", &macs, iface))?;
                val.applied = 1;
                to_update.push((mac_key, val));
            } else if val.state == 0 && val.applied == 1 {
                revoke_mac_on_iface(&mac_key, iface)
                    .with_context(|| format!("revoke {} on {}", &macs, iface))?;
                let _ = remove_port_vid(iface, val.vlan_id);
                val.applied = 0;
                to_update.push((mac_key, val));
            }
        }

        for (mac_key, val) in to_update {
            let _ = map.insert(&mac_key, &val, 0);
        }

        thread::sleep(Duration::from_millis(args.interval_ms));
    }
}
