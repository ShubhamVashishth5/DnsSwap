//! Hostname normalisation and validation (plan section 4.1).
//!
//! Stored names go through [`normalize`], which also accepts URLs pasted from
//! a browser. Incoming query names go through [`fold`], the case/trailing-dot
//! part of the same rules, so both sides compare equal.

/// Lowercase ASCII and strip one trailing dot. Used for incoming query names
/// and as the first step of [`normalize`].
pub fn fold(name: &str) -> String {
    let name = name.strip_suffix('.').unwrap_or(name);
    name.to_ascii_lowercase()
}

/// Turn user input (a hostname or a URL) into the canonical stored form, or
/// explain in plain words why it is not acceptable.
///
/// `https://MyApp.test:8443/login` becomes `myapp.test`; `*.Dev.Test.`
/// becomes `*.dev.test`.
pub fn normalize(input: &str) -> Result<String, String> {
    let host = strip_url(input.trim());
    if host.is_empty() {
        return Err("Enter a hostname".into());
    }
    if !host.is_ascii() {
        return Err(
            "Non-ASCII names are not supported; enter the punycode form (xn--…) instead".into(),
        );
    }
    let name = fold(host);
    validate(&name)?;
    Ok(name)
}

/// Strip `scheme://`, userinfo, port, path, query and fragment.
fn strip_url(s: &str) -> &str {
    let s = match s.find("://") {
        Some(i) => &s[i + 3..],
        None => s,
    };
    let s = match s.find(['/', '?', '#']) {
        Some(i) => &s[..i],
        None => s,
    };
    let s = match s.rfind('@') {
        Some(i) => &s[i + 1..],
        None => s,
    };
    // Strip a `:port` suffix, but only a numeric one with a single colon, so
    // that input like an IPv6 address is left alone and rejected by validate.
    match s.split_once(':') {
        Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => s,
    }
}

/// Validate an already folded name.
fn validate(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("Enter a hostname".into());
    }
    if name.len() > 253 {
        return Err("Hostname is longer than 253 characters".into());
    }
    let rest = match name.strip_prefix("*.") {
        Some(rest) => rest,
        None if name == "*" => {
            return Err("A bare * is not allowed; use a wildcard like *.dev.test".into())
        }
        None => name,
    };
    if rest.is_empty() {
        return Err("A bare * is not allowed; use a wildcard like *.dev.test".into());
    }
    for label in rest.split('.') {
        if label.is_empty() {
            return Err("Hostname has an empty label (two dots in a row?)".into());
        }
        if label.len() > 63 {
            return Err(format!("Label '{label}' is longer than 63 characters"));
        }
        if label.contains('*') {
            return Err(
                "A wildcard is only allowed as the whole first label, like *.dev.test".into(),
            );
        }
        if let Some(c) = label
            .chars()
            .find(|c| !(c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-' || *c == '_'))
        {
            return Err(format!(
                "Hostname contains '{c}'; only letters, digits, '-' and '_' are allowed"
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!("Label '{label}' must not start or end with '-'"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fold_lowercases_and_strips_one_dot() {
        assert_eq!(fold("MyApp.Test."), "myapp.test");
        assert_eq!(fold("a.test.."), "a.test.");
        assert_eq!(fold("nas"), "nas");
    }

    #[test]
    fn url_stripping() {
        assert_eq!(
            normalize("https://MyApp.test:8443/login").unwrap(),
            "myapp.test"
        );
        assert_eq!(
            normalize("http://user:pw@host.test/x?y=1").unwrap(),
            "host.test"
        );
        assert_eq!(normalize("host.test?q=1").unwrap(), "host.test");
        assert_eq!(normalize("host.test#frag").unwrap(), "host.test");
        assert_eq!(normalize("host.test:80").unwrap(), "host.test");
        assert_eq!(normalize("  host.test  ").unwrap(), "host.test");
        assert_eq!(normalize("ftp://files.test/").unwrap(), "files.test");
    }

    #[test]
    fn case_and_trailing_dot() {
        assert_eq!(normalize("API.Example.COM.").unwrap(), "api.example.com");
        assert!(normalize("a.test..").is_err());
        assert!(normalize(".").is_err());
    }

    #[test]
    fn label_rules() {
        assert_eq!(normalize("nas").unwrap(), "nas");
        assert_eq!(normalize("my_host-1.test").unwrap(), "my_host-1.test");
        assert!(normalize("").is_err());
        assert!(normalize("a..b").is_err());
        assert!(normalize(".a.test").is_err());
        assert!(normalize("-a.test").is_err());
        assert!(normalize("a-.test").is_err());
        assert!(normalize("a b.test").is_err());
        assert!(normalize("a!.test").is_err());
        assert!(normalize(&format!("{}.test", "a".repeat(63))).is_ok());
        assert!(normalize(&format!("{}.test", "a".repeat(64))).is_err());
        let long = vec!["a".repeat(60); 5].join(".");
        assert!(long.len() > 253);
        assert!(normalize(&long).is_err());
        let ok = vec!["a".repeat(62); 4].join(".");
        assert!(ok.len() <= 253);
        assert!(normalize(&ok).is_ok());
    }

    #[test]
    fn wildcard_rules() {
        assert_eq!(normalize("*.Dev.Test").unwrap(), "*.dev.test");
        assert_eq!(normalize("*.lan").unwrap(), "*.lan");
        assert!(normalize("*").is_err());
        assert!(normalize("*.").is_err());
        assert!(normalize("a.*.test").is_err());
        assert!(normalize("*a.test").is_err());
        assert!(normalize("*.*.test").is_err());
        assert!(normalize("**.test").is_err());
    }

    #[test]
    fn non_ascii_rejected_with_punycode_hint() {
        let err = normalize("bücher.test").unwrap_err();
        assert!(err.contains("punycode"), "{err}");
        assert_eq!(
            normalize("xn--bcher-kva.test").unwrap(),
            "xn--bcher-kva.test"
        );
    }

    #[test]
    fn ipv6_like_input_rejected() {
        assert!(normalize("::1").is_err());
        assert!(normalize("[::1]").is_err());
    }
}
