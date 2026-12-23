//! Try the app without a real account:
//!   cargo run --example mock_server
//! then sign in to http://127.0.0.1:8087 with the details it prints.
//! Open http://127.0.0.1:8087/demo/login to try the browser extension, or
//! http://127.0.0.1:8087/demo/add to act as another device saving a login.
#[path = "../tests/support/mod.rs"]
mod support;

#[tokio::main]
async fn main() {
    let m = support::Mock::start(8087, None, true).await;
    for (n, u, p, w) in [
        ("Allotment Society", "sam.reyes", "marrow-Frost-41", "https://allotment.example"),
        ("Billing Portal", "accounts@northquay.example", "Ledger!Pine72", "https://billing.example"),
        ("City Library", "2210048812", "quiet-Shelf-19", "https://library.example"),
        ("Demo Login", "demo.user", "fill-Me-In-27", "http://127.0.0.1:8087"),
        ("Demo Login (admin)", "demo.admin", "other-Lock-33", "http://127.0.0.1:8087"),
        ("Domain Registrar", "sam@example.com", "zoneFile+Kelp8", "https://registrar.example"),
        ("Home Router", "admin", "attic-Cable-305", "http://192.168.1.1"),
        ("Payroll", "sreyes", "Friday%Oat66", "https://payroll.example"),
        ("Staging Database", "deploy", "cobalt-Heron-7731", "https://db.staging.example"),
        ("Team Wiki", "sam@example.com", "margin-Note-52", "https://wiki.example"),
        ("Train Tickets", "sam@example.com", "platform-Nine-14", "https://rail.example"),
        ("Weather Station", "sam", "barometer-Up-3", "https://weather.example"),
    ] {
        let mut c = m.login(n, u, p, w);
        if n == "Domain Registrar" {
            c["login"]["totp"] = m.user.encrypt(b"GEZDGNBVGY3TQOJQ").into();
            c["notes"] = m.user.encrypt(b"Renewal is billed every March. Transfer lock is on.").into();
            c["folderId"] = "f1".into();
            c["favorite"] = true.into();
            c["creationDate"] = "2025-02-11T09:00:00Z".into();
            c["login"]["passwordRevisionDate"] = "2026-11-30T16:20:00Z".into();
            c["passwordHistory"] = serde_json::json!([{"password": m.user.encrypt(b"zoneFile+Dulse7"), "lastUsedDate": "2026-11-30T16:20:00Z"},
                {"password": m.user.encrypt(b"zoneFile+Laver6"), "lastUsedDate": "2026-03-02T10:00:00Z"}]);
            c["fields"] = serde_json::json!([{"type": 1, "name": m.user.encrypt(b"Support PIN"), "value": m.user.encrypt(b"4471")}]);
        }
        if n == "Payroll" {
            c["reprompt"] = 1.into();
        }
        m.put(c, None);
    }
    for (n, u, c) in [("Harbour Mailbox", "office@harbour.example", "c3"), ("Harbour Firewall", "admin", "c2"), ("Office Alarm", "keypad", "c4")] {
        m.put(m.shared_login(n, u, "gull-Rope-88", c), None);
    }
    println!("Server   {}\nEmail    {}\nPassword {}", m.url(), support::EMAIL, support::PASSWORD);
    std::future::pending::<()>().await
}
