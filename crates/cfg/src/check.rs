//! The rules that span fields, run on a parsed [`Blob`]: by the packer
//! before it writes a blob, and by the kernel at every boot (fail closed).
//! They mirror `urmqtt-config-schema`'s validators on the TOML form; the
//! conformance tests in that crate check that both accept and refuse the
//! same configurations.

use crate::blob::Blob;
use crate::fields::{self, tag};
use crate::{CfgError, err};

/// Whether `env` is a valid environment name: `[a-z0-9-]+`.
pub fn valid_env(env: &str) -> bool {
    !env.is_empty()
        && env
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Whether a configuration may use development options: the blob says
/// `env = "dev"` and the code running the check is a dev build.
pub const DEV_ENV: &str = "dev";

/// How `{id}` may appear in a topic filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placeholder {
    Allowed,
    Forbidden,
}

/// Placeholder for the device id in ACL patterns.
pub const ID_PLACEHOLDER: &str = "{id}";

/// Validates an MQTT topic filter (MQTT 3.1.1 section 4.7) against the
/// limits; `{id}` is accepted only as a whole level and only when allowed.
pub fn check_topic_filter(
    key: &'static str,
    filter: &str,
    max_len: u64,
    max_levels: u64,
    placeholder: Placeholder,
) -> Result<(), CfgError> {
    if filter.is_empty() {
        return Err(err(key, "topic filter must not be empty"));
    }
    if filter.len() as u64 > max_len {
        return Err(err(key, "a filter is longer than limits.max_topic_len"));
    }
    if filter.contains('\0') {
        return Err(err(key, "a filter contains a NUL character"));
    }
    let levels = filter.split('/').count() as u64;
    if levels > max_levels {
        return Err(err(
            key,
            "a filter has more than limits.max_topic_levels levels",
        ));
    }
    let last = levels.saturating_sub(1);
    for (i, level) in filter.split('/').enumerate() {
        if level.contains('#') && (level != "#" || i as u64 != last) {
            return Err(err(key, "'#' must be the whole last level"));
        }
        if level.contains('+') && level != "+" {
            return Err(err(key, "'+' must be a whole level"));
        }
        if level.contains(['{', '}']) {
            if level != ID_PLACEHOLDER {
                return Err(err(key, "braces are only allowed as the whole level {id}"));
            }
            if placeholder == Placeholder::Forbidden {
                return Err(err(key, "{id} is not allowed here"));
            }
        }
    }
    let first = filter.split('/').next();
    if first == Some("$urmqtt") {
        return Err(err(
            key,
            "the $urmqtt/ namespace is reserved for the control channel",
        ));
    }
    if first == Some("$SYS") {
        return Err(err(
            key,
            "the $SYS/ namespace belongs to acl.operator_ids; no pattern grants it",
        ));
    }
    Ok(())
}

/// Identity patterns: an exact id, or a prefix ending in `*`.
pub fn check_identity_pattern(key: &'static str, p: &str) -> Result<(), CfgError> {
    let core = p.strip_suffix('*').unwrap_or(p);
    if core.is_empty() && !p.ends_with('*') {
        return Err(err(key, "empty identity pattern"));
    }
    if !core
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(err(
            key,
            "identities use [A-Za-z0-9-_.:], `*` only at the end",
        ));
    }
    Ok(())
}

fn exact_identity(key: &'static str, id: &str) -> Result<(), CfgError> {
    if id.ends_with('*') || check_identity_pattern(key, id).is_err() {
        return Err(err(
            key,
            "must be an exact identity ([A-Za-z0-9-_.:]+, no wildcard)",
        ));
    }
    Ok(())
}

fn filters(
    key: &'static str,
    b: &Blob<'_>,
    t: u16,
    max_len: u64,
    max_levels: u64,
    ph: Placeholder,
) -> Result<(), CfgError> {
    b.strs(t)
        .try_for_each(|f| check_topic_filter(key, f, max_len, max_levels, ph))
}

fn is_hex_serial(s: &str) -> bool {
    let s = s.as_bytes();
    s.len().is_multiple_of(2)
        && s.len() <= 40
        && !s.is_empty()
        && s.iter().all(u8::is_ascii_hexdigit)
}

/// Checks the whole configuration. `dev_allowed`: the code running this
/// check may accept development options (a dev kernel, or a host tool
/// packing for the dev environment). Even then they are accepted only for
/// `env = "dev"`.
pub fn check(b: &Blob<'_>, dev_allowed: bool) -> Result<(), CfgError> {
    let env = b.str(tag::ENV);
    if !valid_env(env) {
        return Err(err("env", "must match [a-z0-9-]+"));
    }
    let dev = env == DEV_ENV;
    if dev && !dev_allowed {
        return Err(err(
            "env",
            "the dev environment is refused by a release kernel",
        ));
    }
    // Development-only fields: any value other than the default needs dev.
    if !dev {
        for (f, v) in b.present() {
            if f.dev_only && !is_default(f, v) {
                return Err(err(
                    f.key,
                    "development option, refused outside env = \"dev\"",
                ));
            }
        }
    }

    network(b, dev)?;
    update(b)?;
    let limits = limits(b)?;
    let (max_len, max_levels) = limits;
    plaintext(b, max_len, max_levels)?;
    websocket(b, max_len, max_levels)?;
    metrics(b)?;
    filters(
        "acl.device_publish",
        b,
        tag::ACL_DEVICE_PUBLISH,
        max_len,
        max_levels,
        Placeholder::Allowed,
    )?;
    filters(
        "acl.device_subscribe",
        b,
        tag::ACL_DEVICE_SUBSCRIBE,
        max_len,
        max_levels,
        Placeholder::Allowed,
    )?;
    filters(
        "acl.service_publish",
        b,
        tag::ACL_SERVICE_PUBLISH,
        max_len,
        max_levels,
        Placeholder::Allowed,
    )?;
    filters(
        "acl.service_subscribe",
        b,
        tag::ACL_SERVICE_SUBSCRIBE,
        max_len,
        max_levels,
        Placeholder::Allowed,
    )?;
    filters(
        "storage.telemetry_topics",
        b,
        tag::ST_TELEMETRY,
        max_len,
        max_levels,
        Placeholder::Forbidden,
    )?;
    for id in b.strs(tag::ACL_SERVICE_IDS) {
        check_identity_pattern("acl.service_ids", id)?;
    }
    for (seen, id) in b.strs(tag::ACL_OPERATOR_IDS).enumerate() {
        exact_identity("acl.operator_ids", id)?;
        if b.strs(tag::ACL_SERVICE_IDS)
            .any(|p| match p.strip_suffix('*') {
                Some(prefix) => id.starts_with(prefix),
                None => p == id,
            })
        {
            return Err(err(
                "acl.operator_ids",
                "also matches acl.service_ids: an identity has one role",
            ));
        }
        if b.strs(tag::ACL_OPERATOR_IDS).take(seen).any(|o| o == id) {
            return Err(err("acl.operator_ids", "listed twice"));
        }
    }
    for id in b.strs(tag::CTL_SERVICE_IDS) {
        exact_identity("control.service_ids", id)?;
    }
    if b.strs(tag::CTL_SERVICE_IDS).next().is_some() && b.key32(tag::CTL_PUBLIC_KEY).is_none() {
        return Err(err(
            "control.public_key",
            "required when control.service_ids is not empty",
        ));
    }

    storage(b, dev)?;
    memory(b)?;
    for s in b.strs(tag::TLS_REVOKED) {
        if !is_hex_serial(s) {
            return Err(err(
                "tls.revocation_list",
                "an entry is not a hex certificate serial",
            ));
        }
    }
    for s in b.strs(tag::CPU_DISABLE) {
        if urmqtt_dispatch::Feature::from_name(s).is_none() {
            return Err(err("cpu.disable", "unknown feature"));
        }
    }
    for (i, s) in b.strs(tag::CPU_DISABLE).enumerate() {
        if b.strs(tag::CPU_DISABLE).take(i).any(|o| o == s) {
            return Err(err("cpu.disable", "a feature is listed twice"));
        }
    }
    time(b)?;
    log_tls(b)?;
    bridge(b, max_len, max_levels)?;
    for (key, t) in [
        ("observability.syslog_udp", tag::OBS_SYSLOG),
        ("observability.metrics_udp", tag::OBS_METRICS),
    ] {
        if let Some((_, port)) = b.addr(t)
            && port == 0
        {
            return Err(err(key, "port must not be 0"));
        }
    }
    // The same CA may not be both operational and bootstrap.
    for o in b.bins(tag::TRUST_OPERATIONAL) {
        if b.bins(tag::TRUST_BOOTSTRAP).any(|x| x == o) {
            return Err(err(
                "trust.bootstrap",
                "a CA cannot be both operational and bootstrap",
            ));
        }
    }
    // Certificate and key come together.
    if b.bin(tag::TLS_CERT).is_empty() != b.bin(tag::TLS_KEY).is_empty() {
        return Err(err(
            "tls.cert",
            "tls.cert and tls.key must be given together",
        ));
    }
    Ok(())
}

/// Whether the stored value `v` equals the field's default.
fn is_default(f: &fields::Field, v: &[u8]) -> bool {
    match f.kind {
        fields::Kind::Bool(d) => v == [u8::from(d)],
        fields::Kind::UInt { default, .. } => {
            v.iter()
                .take(8)
                .enumerate()
                .fold(0u64, |a, (i, x)| a | (u64::from(*x) << (8 * i)))
                == default
        }
        _ => false,
    }
}

/// An allow-list: well-formed entries, none twice; an IPv6 network only in
/// format 23 or later (ADR-334).
fn allow_list(b: &Blob<'_>, t: u16, key: &'static str) -> Result<(), CfgError> {
    use crate::plain;
    for (n, s) in b.strs(t).enumerate() {
        let net = plain::parse_allow(s).map_err(|m| err(key, m))?;
        if net.is_v6() && b.version() < 23 {
            return Err(err(key, "an IPv6 network needs configuration format 23"));
        }
        if b.strs(t)
            .take(n)
            .any(|o| plain::parse_allow(o).ok() == Some(net))
        {
            return Err(err(key, "a network is listed twice"));
        }
    }
    Ok(())
}

/// `network.ipv6*` (NEXT-1, ADR-334).
fn ipv6(b: &Blob<'_>) -> Result<(), CfgError> {
    use crate::net::{is_link_local6, parse_ipv6_address, parse_ipv6_gateway, same_prefix6};
    let mode = b.variant(tag::NET_IPV6); // 0 off, 1 slaac, 2 static
    let (addr, gw) = (b.str(tag::NET_IPV6_ADDRESS), b.str(tag::NET_IPV6_GATEWAY));
    if mode != 2 {
        if !addr.is_empty() || !gw.is_empty() {
            return Err(err(
                "network.ipv6",
                "ipv6_address and ipv6_gateway are only allowed with ipv6 = \"static\"",
            ));
        }
        return Ok(());
    }
    if addr.is_empty() {
        return Err(err(
            "network.ipv6_address",
            "required when ipv6 = \"static\"",
        ));
    }
    if gw.is_empty() {
        return Err(err(
            "network.ipv6_gateway",
            "required when ipv6 = \"static\"",
        ));
    }
    let (a, len) = parse_ipv6_address(addr).map_err(|m| err("network.ipv6_address", m))?;
    let g = parse_ipv6_gateway(gw).map_err(|m| err("network.ipv6_gateway", m))?;
    if !is_link_local6(&g) && !same_prefix6(&a, &g, len) {
        return Err(err(
            "network.ipv6_gateway",
            "must be link-local (fe80::/10) or inside network.ipv6_address's prefix: the router has to be on the link",
        ));
    }
    if g == a {
        return Err(err(
            "network.ipv6_gateway",
            "must not be the broker's own address",
        ));
    }
    Ok(())
}

fn network(b: &Blob<'_>, dev: bool) -> Result<(), CfgError> {
    ipv6(b)?;
    let mode = b.variant(tag::NET_MODE); // 0 dhcp, 1 static, 2 auto
    let has_addr = b.cidr(tag::NET_ADDRESS).is_some();
    let has_gw = b.ipv4(tag::NET_GATEWAY).is_some();
    if mode == 0 {
        if has_addr || has_gw {
            return Err(err(
                "network",
                "address/gateway are only allowed with mode = \"static\" or \"auto\"",
            ));
        }
        if b.raw(tag::NET_DHCP_TIMEOUT).is_some() {
            return Err(err(
                "network.dhcp_timeout_s",
                "only allowed with mode = \"auto\"",
            ));
        }
    } else {
        if !has_addr {
            return Err(err(
                "network.address",
                "required when mode is static or auto",
            ));
        }
        if !has_gw {
            return Err(err(
                "network.gateway",
                "required when mode is static or auto",
            ));
        }
        if mode == 1 && b.raw(tag::NET_DHCP_TIMEOUT).is_some() {
            return Err(err(
                "network.dhcp_timeout_s",
                "only allowed with mode = \"auto\"",
            ));
        }
    }
    // 0: from DHCP, else 1500 (NOW-19, ADR-264); otherwise a usable MTU.
    let mtu = b.uint(tag::NET_MTU);
    if mtu != 0 && mtu < fields::MIN_MTU {
        return Err(err(
            "network.mtu",
            "must be 0 (from DHCP, else 1500) or 576 to 9000",
        ));
    }
    let tls_port = b.uint(tag::NET_TLS_PORT);
    if tls_port == 0 && !b.bool(tag::PL_ENABLED) {
        return Err(err(
            "network.mqtt_tls_port",
            "0 (the TLS listener off) is only allowed with plaintext.enabled = true: a broker needs at least one listener",
        ));
    }
    let plain = b.uint(tag::NET_PLAIN_PORT);
    if plain != 0 {
        if !dev {
            return Err(err(
                "network.mqtt_plain_port",
                "plaintext MQTT is only allowed in env = \"dev\"",
            ));
        }
        if tls_port != 0 && plain == tls_port {
            return Err(err(
                "network.mqtt_plain_port",
                "must differ from mqtt_tls_port",
            ));
        }
    }
    Ok(())
}

/// Whether `id` is a role the plaintext listener never grants: a service id
/// (exact or prefix pattern), an operator or a control identity.
fn holds_other_role(b: &Blob<'_>, id: &str) -> bool {
    b.strs(tag::ACL_SERVICE_IDS)
        .any(|p| match p.strip_suffix('*') {
            Some(prefix) => id.starts_with(prefix),
            None => p == id,
        })
        || b.strs(tag::ACL_OPERATOR_IDS).any(|o| o == id)
        || b.strs(tag::CTL_SERVICE_IDS).any(|c| c == id)
}

const ROLE_MSG: &str = "is also an acl.service_ids, acl.operator_ids or control.service_ids identity: plaintext clients never hold those roles, pick another name";

/// The `[plaintext]` section (P1, ADR-229). What is written must be well
/// formed whether or not the listener is on; what the listener needs, and
/// what must not contradict the mode, is checked when it is on.
fn plaintext(b: &Blob<'_>, max_len: u64, max_levels: u64) -> Result<(), CfgError> {
    use crate::net::Cidr;
    use crate::plain;

    let enabled = b.bool(tag::PL_ENABLED);
    let anywhere = b.bool(tag::PL_ANYWHERE);
    let auth = b.variant(tag::PL_AUTH);
    let (password, anonymous, by_ip) = (auth == 0, auth == 1, auth == 2);

    // Well-formed entries, enabled or not.
    allow_list(b, tag::PL_ALLOW_FROM, "plaintext.allow_from")?;
    for (n, s) in b.strs(tag::PL_USERS).enumerate() {
        let (id, _) = plain::parse_user(s).map_err(|m| err("plaintext.users", m))?;
        let earlier = b.strs(tag::PL_USERS).take(n);
        if earlier
            .filter_map(|o| o.split_once(' '))
            .any(|(other, _)| other == id)
        {
            return Err(err("plaintext.users", "an id is listed twice"));
        }
    }
    for (n, s) in b.strs(tag::PL_IP_IDENTITIES).enumerate() {
        let (net, _) =
            plain::parse_ip_identity(s).map_err(|m| err("plaintext.ip_identities", m))?;
        let dup = b
            .strs(tag::PL_IP_IDENTITIES)
            .take(n)
            .filter_map(|o| plain::parse_ip_identity(o).ok())
            .any(|(other, _)| other == net);
        if dup {
            return Err(err("plaintext.ip_identities", "a network is listed twice"));
        }
    }
    plain::check_identity(b.str(tag::PL_ANON_ID))
        .map_err(|m| err("plaintext.anonymous_identity", m))?;
    for (key, t) in [
        ("plaintext.acl_publish", tag::PL_ACL_PUBLISH),
        ("plaintext.acl_subscribe", tag::PL_ACL_SUBSCRIBE),
    ] {
        for f in b.strs(t) {
            check_topic_filter(key, f, max_len, max_levels, Placeholder::Allowed)?;
            if f.starts_with('$') {
                return Err(err(key, "no filter may start with $ (broker topics)"));
            }
        }
    }

    if !enabled {
        if anywhere {
            return Err(err(
                "plaintext.allow_from_anywhere",
                "is set but plaintext is not enabled: remove it, so the file does not look more dangerous than it is",
            ));
        }
        return Ok(());
    }

    // The listener is on: it needs its allow-list and its logins.
    let nets = b.strs(tag::PL_ALLOW_FROM).count();
    if anywhere && nets > 0 {
        return Err(err(
            "plaintext.allow_from_anywhere",
            "overrides allow_from: remove one of the two",
        ));
    }
    if !anywhere && nets == 0 {
        return Err(err(
            "plaintext.allow_from",
            "required when plaintext is enabled: the networks that may connect (for example 10.0.0.0/8), or allow_from_anywhere = true",
        ));
    }
    let port = b.uint(tag::PL_PORT);
    if b.uint(tag::NET_TLS_PORT) != 0 && port == b.uint(tag::NET_TLS_PORT) {
        return Err(err(
            "plaintext.port",
            "must differ from network.mqtt_tls_port",
        ));
    }
    if port != 0 && port == b.uint(tag::NET_PLAIN_PORT) {
        return Err(err(
            "plaintext.port",
            "must differ from network.mqtt_plain_port",
        ));
    }
    let users = b.strs(tag::PL_USERS).count();
    let ip_ids = b.strs(tag::PL_IP_IDENTITIES).count();
    let anon_id = b.str(tag::PL_ANON_ID);
    let anon_default = anon_id == "lan";
    if password {
        if users == 0 {
            return Err(err(
                "plaintext.users",
                "auth = \"password\" needs at least one account",
            ));
        }
        if ip_ids > 0 {
            return Err(err(
                "plaintext.ip_identities",
                "only used with auth = \"ip\"",
            ));
        }
        if !anon_default {
            return Err(err(
                "plaintext.anonymous_identity",
                "only used with auth = \"anonymous\"",
            ));
        }
        for s in b.strs(tag::PL_USERS) {
            let id = s.split_once(' ').map_or(s, |(id, _)| id);
            if holds_other_role(b, id) {
                return Err(err("plaintext.users", ROLE_MSG));
            }
        }
    } else if anonymous {
        if users > 0 {
            return Err(err("plaintext.users", "only used with auth = \"password\""));
        }
        if ip_ids > 0 {
            return Err(err(
                "plaintext.ip_identities",
                "only used with auth = \"ip\"",
            ));
        }
        if holds_other_role(b, anon_id) {
            return Err(err("plaintext.anonymous_identity", ROLE_MSG));
        }
    } else if by_ip {
        if ip_ids == 0 {
            return Err(err(
                "plaintext.ip_identities",
                "auth = \"ip\" needs at least one network",
            ));
        }
        if users > 0 {
            return Err(err("plaintext.users", "only used with auth = \"password\""));
        }
        if !anon_default {
            return Err(err(
                "plaintext.anonymous_identity",
                "only used with auth = \"anonymous\"",
            ));
        }
        for s in b.strs(tag::PL_IP_IDENTITIES) {
            let Ok((net, id)) = plain::parse_ip_identity(s) else {
                continue;
            };
            if holds_other_role(b, id) {
                return Err(err("plaintext.ip_identities", ROLE_MSG));
            }
            // A network outside allow_from would never match: say so.
            if !anywhere
                && !b
                    .strs(tag::PL_ALLOW_FROM)
                    .filter_map(|a| Cidr::parse(a).ok())
                    .any(|a| a.contains_net(&net))
            {
                return Err(err(
                    "plaintext.ip_identities",
                    "a network is not inside allow_from, so no client could ever match it",
                ));
            }
        }
    }
    Ok(())
}

const WS_ROLE_MSG: &str = "is also an acl.service_ids, acl.operator_ids or control.service_ids identity: password logins over WebSocket never hold those roles, pick another name";

/// The `[websocket]` section (ADR-272). As for `[plaintext]`: what is written
/// is well formed whether or not the listener is on; what the listener needs,
/// and what must not contradict the mode, is checked when it is on.
fn websocket(b: &Blob<'_>, max_len: u64, max_levels: u64) -> Result<(), CfgError> {
    use crate::plain;
    use crate::ws;

    ws::check_path(b.str(tag::WS_PATH)).map_err(|m| err("websocket.path", m))?;
    for (n, o) in b.strs(tag::WS_ORIGINS).enumerate() {
        ws::check_origin(o).map_err(|m| err("websocket.origins", m))?;
        if b.strs(tag::WS_ORIGINS).take(n).any(|x| x == o) {
            return Err(err("websocket.origins", "an origin is listed twice"));
        }
    }
    for (n, s) in b.strs(tag::WS_USERS).enumerate() {
        let (id, _) = plain::parse_user(s).map_err(|m| err("websocket.users", m))?;
        if b.strs(tag::WS_USERS)
            .take(n)
            .filter_map(|o| o.split_once(' '))
            .any(|(other, _)| other == id)
        {
            return Err(err("websocket.users", "an id is listed twice"));
        }
    }
    for (key, t) in [
        ("websocket.acl_publish", tag::WS_ACL_PUBLISH),
        ("websocket.acl_subscribe", tag::WS_ACL_SUBSCRIBE),
    ] {
        for f in b.strs(t) {
            check_topic_filter(key, f, max_len, max_levels, Placeholder::Allowed)?;
            if f.starts_with('$') {
                return Err(err(key, "no filter may start with $ (broker topics)"));
            }
        }
    }
    if !b.bool(tag::WS_ENABLED) {
        return Ok(());
    }
    // wss:// is TLS: the listener rides on the TLS listener's certificate,
    // key and trust anchors.
    let tls_port = b.uint(tag::NET_TLS_PORT);
    if tls_port == 0 {
        return Err(err(
            "websocket.enabled",
            "needs the TLS listener (network.mqtt_tls_port not 0): wss:// uses its certificate and key",
        ));
    }
    let port = b.uint(tag::WS_PORT);
    if port == tls_port {
        return Err(err(
            "websocket.port",
            "must differ from network.mqtt_tls_port",
        ));
    }
    if port == b.uint(tag::NET_PLAIN_PORT) {
        return Err(err(
            "websocket.port",
            "must differ from network.mqtt_plain_port",
        ));
    }
    if b.bool(tag::PL_ENABLED) && port == b.uint(tag::PL_PORT) {
        return Err(err("websocket.port", "must differ from plaintext.port"));
    }
    let users = b.strs(tag::WS_USERS).count();
    let origins = b.strs(tag::WS_ORIGINS).count();
    if b.variant(tag::WS_AUTH) == 1 {
        if users == 0 {
            return Err(err(
                "websocket.users",
                "auth = \"password\" needs at least one account",
            ));
        }
        if origins == 0 {
            return Err(err(
                "websocket.origins",
                "required with auth = \"password\": the web pages (https://app.example.com) that may connect; without it any web site a user visits could log in with the browser's help",
            ));
        }
        for s in b.strs(tag::WS_USERS) {
            let id = s.split_once(' ').map_or(s, |(id, _)| id);
            if holds_other_role(b, id) {
                return Err(err("websocket.users", WS_ROLE_MSG));
            }
        }
    } else if users > 0 {
        return Err(err("websocket.users", "only used with auth = \"password\""));
    }
    Ok(())
}

/// The refusals of the log shipping keys (ADR-318), shared with the TOML path.
pub const LOG_TLS_CA_MSG: &str =
    "required when observability.log_tls is set (the collector's trust anchors)";
pub const LOG_TLS_UNUSED_MSG: &str = "only allowed with observability.log_tls";
pub const LOG_TLS_ADDR_MSG: &str = "must be a unicast IPv4 address (not 0.0.0.0/8, 127.0.0.0/8, multicast or broadcast) and a port other than 0";
pub const LOG_TLS_NAME_MSG: &str = "must be a DNS name: labels of letters, digits and '-' (not first or last), 1 to 63 bytes each, dots between, at most 253 bytes";

/// Whether `name` is a DNS name a certificate can carry (RFC 1123 §2.1 host
/// names, case-insensitive; no wildcard, no trailing dot, not all digits in
/// the last label, so that an IPv4 literal is not mistaken for one).
pub fn valid_dns_name(name: &str) -> bool {
    if name.is_empty() || name.len() > fields::MAX_LOG_TLS_NAME_LEN {
        return false;
    }
    let mut last_numeric = false;
    for label in name.split('.') {
        let b = label.as_bytes();
        let (Some(first), Some(last)) = (b.first(), b.last()) else {
            return false;
        };
        if b.len() > 63
            || *first == b'-'
            || *last == b'-'
            || !b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
        {
            return false;
        }
        last_numeric = b.iter().all(u8::is_ascii_digit);
    }
    !last_numeric
}

/// `observability.log_tls*` (ADR-318): a collector needs its trust anchors;
/// the other keys mean nothing without a collector.
fn log_tls(b: &Blob<'_>) -> Result<(), CfgError> {
    let Some((addr, port)) = b.addr(tag::OBS_LOG_TLS) else {
        for (key, t) in [
            ("observability.log_tls_name", tag::OBS_LOG_TLS_NAME),
            ("observability.log_tls_ca", tag::OBS_LOG_TLS_CA),
            ("observability.log_tls_queue_kb", tag::OBS_LOG_TLS_QUEUE_KB),
        ] {
            if b.raw(t).is_some() {
                return Err(err(key, LOG_TLS_UNUSED_MSG));
            }
        }
        return Ok(());
    };
    if port == 0 || matches!(addr[0], 0 | 127 | 224..=255) {
        return Err(err("observability.log_tls", LOG_TLS_ADDR_MSG));
    }
    if b.bins(tag::OBS_LOG_TLS_CA).next().is_none() {
        return Err(err("observability.log_tls_ca", LOG_TLS_CA_MSG));
    }
    let name = b.str(tag::OBS_LOG_TLS_NAME);
    if !name.is_empty() && !valid_dns_name(name) {
        return Err(err("observability.log_tls_name", LOG_TLS_NAME_MSG));
    }
    Ok(())
}

/// The refusals of the `[bridge]` keys (NEXT-8, ADR-432), shared with the TOML path.
pub const BRIDGE_UNUSED_MSG: &str = "only allowed with bridge.upstream";
pub const BRIDGE_OWN_ADDR_MSG: &str =
    "must not be the broker's own address (network.address): the bridge would export to itself";
pub const BRIDGE_CA_MSG: &str =
    "required when bridge.upstream is set (the upstream's trust anchors)";
pub const BRIDGE_CLIENT_ID_MSG: &str = "required when bridge.upstream is set: 1 to 64 bytes of [A-Za-z0-9-_.:], a client id no other client of the upstream uses";
pub const BRIDGE_TOPICS_MSG: &str = "required when bridge.upstream is set: the topic filters to forward (for example \"sensors/#\")";
pub const BRIDGE_DOLLAR_MSG: &str =
    "topics that start with $ ($SYS, $share, $urmqtt) are never forwarded";
pub const BRIDGE_TWICE_MSG: &str = "listed twice";
pub const BRIDGE_PREFIX_MSG: &str =
    "must be a topic prefix: no '+', '#' or NUL, not starting with '$', at most 128 bytes";
pub const BRIDGE_PAIR_MSG: &str = "bridge.cert and bridge.key must be given together";
pub const BRIDGE_USERNAME_MSG: &str =
    "must not hold control characters (at most 256 bytes of text)";
pub const BRIDGE_PASSWORD_MSG: &str =
    "needs bridge.username (MQTT 3.1.1 has no password without a user name), and must not be empty";
pub const BRIDGE_IGNORE_MSG: &str = "must be exact identities ([A-Za-z0-9-_.:]+, no wildcard)";
pub const BRIDGE_QUEUE_MSG: &str =
    "must be at most an eighth of memory.kernel_heap_mb (the queue lives on the kernel heap)";

/// Whether `id` can be the bridge's MQTT client id.
pub fn valid_bridge_client_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= fields::MAX_BRIDGE_CLIENT_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// Whether `p` can be put before a topic (`bridge.prefix`; empty: none).
pub fn valid_bridge_prefix(p: &str) -> bool {
    p.len() <= fields::MAX_BRIDGE_PREFIX_LEN && !p.contains(['+', '#', '\0']) && !p.starts_with('$')
}

/// Whether `u` can be the bridge's MQTT user name (empty: none).
pub fn valid_bridge_username(u: &str) -> bool {
    u.len() <= fields::MAX_BRIDGE_USERNAME_LEN && !u.chars().any(char::is_control)
}

/// Whether `queue_kb` fits the heap of `heap_mb` MiB: an eighth at most.
pub fn bridge_queue_fits(queue_kb: u64, heap_mb: u64) -> bool {
    queue_kb <= heap_mb * 1024 / 8
}

/// The `[bridge]` section (NEXT-8, ADR-432): an upstream needs its trust
/// anchors, a client id and at least one topic filter; the other keys mean
/// nothing without an upstream.
fn bridge(b: &Blob<'_>, max_len: u64, max_levels: u64) -> Result<(), CfgError> {
    const KEYS: [(&str, u16); 15] = [
        ("bridge.name", tag::BR_NAME),
        ("bridge.ca", tag::BR_CA),
        ("bridge.cert", tag::BR_CERT),
        ("bridge.key", tag::BR_KEY),
        ("bridge.client_id", tag::BR_CLIENT_ID),
        ("bridge.username", tag::BR_USERNAME),
        ("bridge.password_file", tag::BR_PASSWORD),
        ("bridge.topics", tag::BR_TOPICS),
        ("bridge.prefix", tag::BR_PREFIX),
        ("bridge.qos", tag::BR_QOS),
        ("bridge.queue_messages", tag::BR_QUEUE_MESSAGES),
        ("bridge.queue_kb", tag::BR_QUEUE_KB),
        ("bridge.queue_full", tag::BR_QUEUE_FULL),
        ("bridge.keepalive_s", tag::BR_KEEPALIVE),
        ("bridge.ignore_from", tag::BR_IGNORE_FROM),
    ];
    let Some((addr, port)) = b.addr(tag::BR_UPSTREAM) else {
        for (key, t) in KEYS {
            if b.raw(t).is_some() {
                return Err(err(key, BRIDGE_UNUSED_MSG));
            }
        }
        return Ok(());
    };
    if port == 0 || matches!(addr[0], 0 | 127 | 224..=255) {
        return Err(err("bridge.upstream", LOG_TLS_ADDR_MSG));
    }
    if b.cidr(tag::NET_ADDRESS).is_some_and(|(own, _)| own == addr) {
        return Err(err("bridge.upstream", BRIDGE_OWN_ADDR_MSG));
    }
    if b.bins(tag::BR_CA).next().is_none() {
        return Err(err("bridge.ca", BRIDGE_CA_MSG));
    }
    let name = b.str(tag::BR_NAME);
    if !name.is_empty() && !valid_dns_name(name) {
        return Err(err("bridge.name", LOG_TLS_NAME_MSG));
    }
    if b.bin(tag::BR_CERT).is_empty() != b.bin(tag::BR_KEY).is_empty() {
        return Err(err("bridge.cert", BRIDGE_PAIR_MSG));
    }
    if !valid_bridge_client_id(b.str(tag::BR_CLIENT_ID)) {
        return Err(err("bridge.client_id", BRIDGE_CLIENT_ID_MSG));
    }
    let user = b.str(tag::BR_USERNAME);
    if !valid_bridge_username(user) {
        return Err(err("bridge.username", BRIDGE_USERNAME_MSG));
    }
    if b.raw(tag::BR_PASSWORD).is_some() && (user.is_empty() || b.bin(tag::BR_PASSWORD).is_empty())
    {
        return Err(err("bridge.password_file", BRIDGE_PASSWORD_MSG));
    }
    if b.strs(tag::BR_TOPICS).next().is_none() {
        return Err(err("bridge.topics", BRIDGE_TOPICS_MSG));
    }
    for (n, f) in b.strs(tag::BR_TOPICS).enumerate() {
        check_topic_filter(
            "bridge.topics",
            f,
            max_len,
            max_levels,
            Placeholder::Forbidden,
        )?;
        if f.starts_with('$') {
            return Err(err("bridge.topics", BRIDGE_DOLLAR_MSG));
        }
        if b.strs(tag::BR_TOPICS).take(n).any(|o| o == f) {
            return Err(err("bridge.topics", BRIDGE_TWICE_MSG));
        }
    }
    if !valid_bridge_prefix(b.str(tag::BR_PREFIX)) {
        return Err(err("bridge.prefix", BRIDGE_PREFIX_MSG));
    }
    for (n, id) in b.strs(tag::BR_IGNORE_FROM).enumerate() {
        if exact_identity("bridge.ignore_from", id).is_err() {
            return Err(err("bridge.ignore_from", BRIDGE_IGNORE_MSG));
        }
        if b.strs(tag::BR_IGNORE_FROM).take(n).any(|o| o == id) {
            return Err(err("bridge.ignore_from", BRIDGE_TWICE_MSG));
        }
    }
    if !bridge_queue_fits(b.uint(tag::BR_QUEUE_KB), b.uint(tag::MEM_HEAP)) {
        return Err(err("bridge.queue_kb", BRIDGE_QUEUE_MSG));
    }
    Ok(())
}

/// The refusal of a trial timeout the automatic confirmation cannot beat (ADR-297).
pub const TRIAL_TIMEOUT_MSG: &str = "must be 0 or longer than update.confirm_after_s (a trial boot would reset before it could be confirmed)";

/// `[update]` (ADR-297): a trial boot must be able to confirm itself before its
/// timeout resets it.
fn update(b: &Blob<'_>) -> Result<(), CfgError> {
    let timeout = b.uint(tag::UPD_TRIAL_TIMEOUT);
    if b.variant(tag::UPD_CONFIRM) == 0 && timeout != 0 && timeout <= b.uint(tag::UPD_CONFIRM_AFTER)
    {
        return Err(err("update.trial_timeout_s", TRIAL_TIMEOUT_MSG));
    }
    Ok(())
}

/// The refusal of a default session expiry above the maximum (ADR-273).
pub const SESSION_EXPIRY_MSG: &str =
    "must not exceed limits.max_session_expiry_s (the longest expiry any session is granted)";

/// The `[metrics]` section (ADR-290). As for `[plaintext]`: what is written is
/// well formed whether or not the endpoint is on; what it needs is checked
/// when it is on. There is no "anywhere": a metrics endpoint without an
/// allow-list is not a configuration.
fn metrics(b: &Blob<'_>) -> Result<(), CfgError> {
    allow_list(b, tag::METRICS_ALLOW_FROM, "metrics.allow_from")?;
    if !b.bool(tag::METRICS_ENABLED) {
        return Ok(());
    }
    if b.strs(tag::METRICS_ALLOW_FROM).next().is_none() {
        return Err(err(
            "metrics.allow_from",
            "required when metrics are enabled: the networks that may scrape (for example 10.0.0.0/8); there is no \"anywhere\"",
        ));
    }
    let port = b.uint(tag::METRICS_PORT);
    let tls_port = b.uint(tag::NET_TLS_PORT);
    if tls_port != 0 && port == tls_port {
        return Err(err(
            "metrics.port",
            "must differ from network.mqtt_tls_port",
        ));
    }
    if port == b.uint(tag::NET_PLAIN_PORT) {
        return Err(err(
            "metrics.port",
            "must differ from network.mqtt_plain_port",
        ));
    }
    if b.bool(tag::PL_ENABLED) && port == b.uint(tag::PL_PORT) {
        return Err(err("metrics.port", "must differ from plaintext.port"));
    }
    if b.bool(tag::WS_ENABLED) && port == b.uint(tag::WS_PORT) {
        return Err(err("metrics.port", "must differ from websocket.port"));
    }
    Ok(())
}

/// Checks the limits and returns `(max_topic_len, max_topic_levels)`.
fn limits(b: &Blob<'_>) -> Result<(u64, u64), CfgError> {
    let packet = b.uint(tag::LIM_PACKET);
    let topic = b.uint(tag::LIM_TOPIC_LEN);
    if topic >= packet {
        return Err(err(
            "limits.max_topic_len",
            "must be smaller than limits.max_packet_size",
        ));
    }
    // Every data core keeps a replica of the retained messages: with up to
    // eight of them the budget may take an eighth of the heap.
    let heap = b.uint(tag::MEM_HEAP) << 20;
    let retained = b.uint(tag::LIM_RETAINED_BYTES);
    if retained == 0 || retained > heap / 8 {
        return Err(err(
            "limits.max_retained_bytes",
            "must be in 1..=an eighth of memory.kernel_heap_mb",
        ));
    }
    // ADR-273 rule 4: a 3.1.1 persistent session gets no more than a 5.0
    // client could be granted.
    if b.uint(tag::LIM_DEFAULT_SESSION_EXPIRY) > b.uint(tag::LIM_MAX_SESSION_EXPIRY) {
        return Err(err("limits.default_session_expiry_s", SESSION_EXPIRY_MSG));
    }
    Ok((topic, b.uint(tag::LIM_TOPIC_LEVELS)))
}

fn storage(b: &Blob<'_>, dev: bool) -> Result<(), CfgError> {
    // Durability shortcuts are for development only (ADR-030): also covered
    // by the dev-only table check, kept here as the explicit rule.
    if !dev {
        for (key, t) in [
            ("storage.require_flush", tag::ST_REQUIRE_FLUSH),
            ("storage.require_data_disk", tag::ST_REQUIRE_DATA_DISK),
            ("storage.refuse_on_corruption", tag::ST_REFUSE_ON_CORRUPTION),
        ] {
            if !b.bool(t) {
                return Err(err(key, "may only be false in env = \"dev\""));
            }
        }
    }
    // Encryption at rest (S7): on needs a usable key, off takes none. With
    // the key from the console (LATER-7, ADR-328) the image holds none.
    let on = b.variant(tag::ST_ENCRYPTION) != 0;
    let key = b.bin(tag::ST_DISK_KEY);
    let console = b.variant(tag::ST_DISK_KEY_SOURCE) != 0;
    if console {
        if !on {
            return Err(err(
                "storage.disk_key_source",
                "\"console\" only with storage.encryption = \"aes-256-xts\"",
            ));
        }
        if !key.is_empty() {
            return Err(err(
                "storage.disk_key",
                "not with storage.disk_key_source = \"console\": the point is that the image holds no key",
            ));
        }
    } else if on {
        if crate::diskkey::check_key(key).is_err() {
            return Err(err(
                "storage.disk_key",
                "required with storage.encryption: 64 bytes, two different halves, not one repeated byte",
            ));
        }
    } else if !key.is_empty() {
        return Err(err(
            "storage.disk_key",
            "only with storage.encryption = \"aes-256-xts\"",
        ));
    }
    Ok(())
}

fn memory(b: &Blob<'_>) -> Result<(), CfgError> {
    let heap = b.uint(tag::MEM_HEAP);
    if !heap.is_power_of_two() {
        return Err(err(
            "memory.kernel_heap_mb",
            "must be a power of two (the heap is one buddy region)",
        ));
    }
    if b.uint(tag::MEM_MIN_FREE) >= heap {
        return Err(err(
            "memory.min_free_mb",
            "must be smaller than memory.kernel_heap_mb",
        ));
    }
    Ok(())
}

fn time(b: &Blob<'_>) -> Result<(), CfgError> {
    for (n, (ip, port)) in b.addrs(tag::TIME_SERVERS).enumerate() {
        let [a, ..] = ip;
        let unusable = port == 0
            || ip == [0, 0, 0, 0]
            || ip == [255, 255, 255, 255]
            || (224..=239).contains(&a)
            || a == 127;
        if unusable {
            return Err(err(
                "time.servers",
                "not 0.0.0.0, loopback, multicast, broadcast, port 0",
            ));
        }
        if b.addrs(tag::TIME_SERVERS).take(n).any(|x| x == (ip, port)) {
            return Err(err("time.servers", "a server is listed twice"));
        }
    }
    Ok(())
}
