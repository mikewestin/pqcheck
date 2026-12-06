use hickory_resolver::TokioResolver;
use hickory_resolver::config::{ResolverConfig, ServerGroup};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::RData;
use std::env;
use std::net::{IpAddr, Ipv4Addr};
use std::process;

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 2 {
        eprintln!("Usage: pqcheck <domain>");
        process::exit(1);
    }

    let domain = args[1].trim().to_lowercase();
    if !is_valid_domain(&domain) {
        eprintln!("'{}' doesn't look like a domain name", domain);
        process::exit(1);
    }

    println!("Checking {domain}...\n");

    // Ask Cloudflare's DNS over encrypted HTTPS (DoH) instead of the local network's DNS.
    let cloudflare = ServerGroup {
        ips: &[
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),
        ],
        server_name: "cloudflare-dns.com",
        path: "/dns-query",
    };
    let config = ResolverConfig::https(&cloudflare);
    let builder = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
    let resolver = match builder.build() {
        Ok(resolver) => resolver,
        Err(e) => {
            eprintln!("Could not set up DNS: {e}");
            process::exit(1);
        }
    };

    println!("Nameservers (who runs the DNS):");
    match resolver.ns_lookup(domain.as_str()).await {
        Ok(answer) => {
            for record in answer.answers() {
                if let RData::NS(ns) = &record.data {
                    println!("  {ns}");
                }
            }
        }
        Err(e) => println!("  none found ({e})"),
    }

    println!("\nMail servers (who receives email):");
    match resolver.mx_lookup(domain.as_str()).await {
        Ok(answer) => {
            for record in answer.answers() {
                if let RData::MX(mx) = &record.data {
                    println!("  priority {}: {}", mx.preference, mx.exchange);
                }
            }
        }
        Err(e) => println!("  none found ({e})"),
    }

    println!("\nEmail protection (can someone fake email from this domain?):");
    check_spf(&resolver, &domain).await;
    check_dmarc(&resolver, &domain).await;
    check_dkim(&resolver, &domain).await;
}

/// Fetch all TXT records for a name, each as one plain string.
/// Ok(list) = the lookup worked (the list may be empty).
/// Err(message) = the lookup itself failed, so we don't know the answer.
async fn txt_records(resolver: &TokioResolver, name: &str) -> Result<Vec<String>, String> {
    match resolver.txt_lookup(name).await {
        Ok(answer) => {
            let mut found = Vec::new();
            for record in answer.answers() {
                if let RData::TXT(txt) = &record.data {
                    let mut text = String::new();
                    for part in &txt.txt_data {
                        text.push_str(&String::from_utf8_lossy(part));
                    }
                    found.push(text);
                }
            }
            Ok(found)
        }
        Err(e) if e.is_no_records_found() => Ok(Vec::new()),
        Err(e) => Err(e.to_string()),
    }
}

async fn check_spf(resolver: &TokioResolver, domain: &str) {
    let records = match txt_records(resolver, domain).await {
        Ok(records) => records,
        Err(e) => {
            println!("  SPF:   COULD NOT CHECK ({e})");
            return;
        }
    };
    let spf: Vec<&String> = records.iter().filter(|r| r.starts_with("v=spf1")).collect();
    match spf.len() {
        0 => println!("  SPF:   MISSING - anyone can claim to send mail as {domain}"),
        1 => {
            let rule = spf[0];
            let verdict = if rule.ends_with("-all") {
                "strict (good)"
            } else if rule.ends_with("~all") {
                "soft fail (ok, -all is stronger)"
            } else {
                "weak (ends without -all or ~all)"
            };
            println!("  SPF:   {verdict}\n         {rule}");
        }
        _ => println!(
            "  SPF:   BROKEN - {} SPF records found, only one is allowed",
            spf.len()
        ),
    }
}

async fn check_dmarc(resolver: &TokioResolver, domain: &str) {
    let name = format!("_dmarc.{domain}");
    let records = match txt_records(resolver, &name).await {
        Ok(records) => records,
        Err(e) => {
            println!("  DMARC: COULD NOT CHECK ({e})");
            return;
        }
    };
    match records.iter().find(|r| r.starts_with("v=DMARC1")) {
        None => println!("  DMARC: MISSING - fake emails are not rejected"),
        Some(rule) => {
            let policy = rule
                .split(';')
                .map(|part| part.trim())
                .find(|part| part.starts_with("p="))
                .unwrap_or("p=none");
            let verdict = match policy {
                "p=reject" => "reject (best)",
                "p=quarantine" => "quarantine (good)",
                _ => "monitor only (p=none, fakes still get through)",
            };
            println!("  DMARC: {verdict}\n         {rule}");
        }
    }
}

async fn check_dkim(resolver: &TokioResolver, domain: &str) {
    // Common selectors: Microsoft 365 uses selector1/selector2, Google uses "google".
    let selectors = ["selector1", "selector2", "google", "default"];
    let mut found_any = false;
    for selector in selectors {
        let name = format!("{selector}._domainkey.{domain}");
        // M365 publishes DKIM as a CNAME pointing elsewhere; the resolver follows it for us.
        if let Ok(records) = txt_records(resolver, &name).await
            && !records.is_empty()
        {
            println!("  DKIM:  found (selector '{selector}')");
            found_any = true;
        }
    }
    if !found_any {
        println!("  DKIM:  not found under common selectors (may still exist under a custom one)");
    }
}

fn is_valid_domain(d: &str) -> bool {
    if d.len() > 253 || !d.contains('.') {
        return false;
    }
    d.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}
