//! The console frame's links to the operator's other products. They are the process's configuration (set by the
//! first server a process starts), so this file holds the only test that configures them.

mod common;

use axum::http::StatusCode;
use common::*;
use flyw8t_server::config::FamilyLink;

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: set FLYW8T_TEST_DATABASE_URL"]
async fn configured_links_are_in_preferences_and_the_footer_identifies_the_server() {
    let mut config = test_config(&fresh_database().await);
    config.family_links = vec![
        FamilyLink {
            label: "AnchorDesk".into(),
            url: "https://desk.example.com/".into(),
        },
        FamilyLink {
            label: "Port<Glass>".into(),
            url: "https://portglass.example.com/?a=1&b=2".into(),
        },
    ];
    let server = start(config).await;
    let admin = server.admin().await;
    // The last is a device nobody has: an error page inside the frame.
    let missing = format!("/devices/{}", uuid::Uuid::new_v4());
    for path in ["/", "/devices", "/audit", "/account", missing.as_str()] {
        let page = admin.get(&server, path).await;
        if path == missing {
            assert_eq!(page.status, StatusCode::NOT_FOUND);
        } else {
            assert_eq!(page.status, StatusCode::OK, "{path}");
        }
        assert!(!page.body.contains(">Products<"), "{path}");
        let (navigation, _) = page.body.split_once("</nav>").unwrap();
        assert!(!navigation.contains("desk.example.com"), "{path}");
        let preferences = page
            .body
            .split_once(r#"<dialog id="console-preferences""#)
            .unwrap()
            .1
            .split_once("</dialog>")
            .unwrap()
            .0;
        assert!(preferences.contains("desk.example.com"), "{path}");
        assert!(page.body.contains("Privacy notice"), "{path}");
        let version = concat!("Flyw8t Server ", env!("CARGO_PKG_VERSION"));
        assert!(page.body.contains(version), "{path}");
        // Check the link and its accessible name independently of sidebar layout and icons.
        let link = page
            .body
            .split("<a ")
            .skip(1)
            .filter_map(|part| part.split_once("</a>"))
            .map(|(link, _)| link)
            .find(|link| link.contains(r#"href="https://desk.example.com/""#))
            .unwrap_or_else(|| panic!("missing product link on {path}"));
        assert!(link.contains(r#"rel="noopener noreferrer""#), "{path}");
        assert!(link.contains(r#"aria-label="AnchorDesk""#), "{path}");
        assert!(link.contains(">AnchorDesk<"), "{path}");
        // A label is text and an address is an attribute: neither becomes markup.
        assert!(page.body.contains("Port&lt;Glass&gt;"), "{path}");
        assert!(
            page.body
                .contains(r#"href="https://portglass.example.com/?a=1&amp;b=2""#),
            "{path}"
        );
    }
    // The sign-in page is for people who have not signed in: it names no other product.
    let login = server
        .request(
            axum::http::Request::get("/login")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    assert!(!login.body.contains("desk.example.com"));
    server.stop().await;
}
