use percent_encoding::percent_decode_str;
use std::{env, ffi::OsString, io};

pub const URL_KEYS: [&str; 6] = [
    "ALL_PROXY",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "all_proxy",
    "http_proxy",
    "https_proxy",
];

pub fn environment() -> io::Result<Vec<(&'static str, OsString)>> {
    let mut values = Vec::new();
    for key in URL_KEYS
        .into_iter()
        .chain(["NO_PROXY", "no_proxy", "NODE_USE_ENV_PROXY"])
    {
        if let Some(value) = env::var_os(key) {
            if URL_KEYS.contains(&key)
                && !value.is_empty()
                && !value.to_str().is_some_and(valid_url)
            {
                // A malformed URL can contain credentials. Diagnose only the variable name.
                return Err(io::Error::other(format!("malformed proxy URL in {key}")));
            }
            values.push((key, value));
        }
    }
    Ok(values)
}

fn valid_url(value: &str) -> bool {
    // URL parsers normalize whitespace, dot segments and empty ports. Check
    // the operator's original spelling before passing it unchanged to a reviewer.
    let (scheme, rest) = value.split_once("://").unwrap_or(("http", value));
    if !matches!(
        scheme.to_ascii_lowercase().as_str(),
        "http" | "https" | "socks" | "socks4" | "socks4a" | "socks5" | "socks5h"
    ) || value
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
        || value.as_bytes().iter().enumerate().any(|(i, &b)| {
            b == b'%'
                && !value
                    .as_bytes()
                    .get(i + 1..i + 3)
                    .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
        })
    {
        return false;
    }
    let (authority, suffix) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    if !matches!(suffix, "" | "/" | "?" | "#" | "?#" | "/?" | "/#" | "/?#")
        || authority.ends_with(':')
        || authority.matches('@').count() > 1
    {
        return false;
    }
    // WHATWG's host parser has no IPv6 interface-zone syntax. Validate a scoped
    // literal with its zone removed, then forward the original authority unchanged.
    let (_, host_port) = authority.rsplit_once('@').unwrap_or(("", authority));
    let mut parsed_authority = host_port.to_owned();
    let scoped = host_port.strip_prefix('[').and_then(|host| {
        let (literal, tail) = host.split_once(']')?;
        let (ip, zone) = literal.split_once("%25")?;
        Some((ip, zone, tail))
    });
    if let Some((ip, zone, tail)) = scoped {
        if ip.parse::<std::net::Ipv6Addr>().is_err()
            || zone.is_empty()
            || !zone
                .bytes()
                .all(|ch| ch.is_ascii_alphanumeric() || b"-._~".contains(&ch))
        {
            return false;
        }
        parsed_authority = format!("[{ip}]{tail}");
    }
    let Ok(parsed) = url::Url::parse(&format!("http://{parsed_authority}")) else {
        return false;
    };
    let credentials = authority.split_once('@').map_or("", |(user, _)| user);
    parsed.host().is_some()
        && parsed.port() != Some(0)
        && !percent_decode_str(credentials).any(|b| b.is_ascii_control())
}

#[cfg(test)]
mod tests {
    use super::valid_url;

    #[test]
    fn admits_operator_proxy_authorities_without_normalizing_invalid_input() {
        for value in [
            "proxy.example:8080",
            "https://u:p%21@proxy.example/",
            "socks5h://[::1]:1080",
            "socks://[fe80::1%25eth0]:1080",
            "HTTP://localhost:3128",
        ] {
            assert!(valid_url(value), "{value}");
        }
        for value in [
            "http://",
            "http://a@b@localhost",
            "ftp://localhost",
            "localhost:",
            "localhost:0",
            "localhost:65536",
            "http://localhost/..",
            "http://local host",
            "http://localhost?key=value",
            "http://localhost#fragment",
            "http://a%0d@localhost",
            "http://a%gg@localhost",
            "http://local%2fhost",
            "http://local\\host",
        ] {
            assert!(!valid_url(value), "{value}");
        }
    }
}
