use hickory_resolver::proto::rr::RData;
use hickory_resolver::Resolver;
use std::env;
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

    let resolver = match Resolver::builder_tokio().and_then(|builder| builder.build()) {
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