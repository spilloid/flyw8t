"""Tests of source inventory extraction without a server or mutable fixtures."""
import unittest

from mcp_surface import (
    catalog_surface,
    production,
    requests_and_commands,
    route_surface,
    ui_surface,
)


class SurfaceTests(unittest.TestCase):
    def test_mounts_chained_and_conditional_methods(self):
        files = {
            "crates/flyw8t-server/src/lib.rs": production("""
                pub fn router() -> Router {
                    let routes = Router::new().merge(admin::routes());
                    #[cfg(feature = "desktop-pilot")]
                    let routes = routes
                        .route("/preview", post(preview).layer(Policy::new((1, 2))));
                    routes.route("/resources/{id}", get(fetch).post(save))
                }

                #[cfg(test)]
                mod tests {
                    fn fake() { Router::new().route("/fake", get(fake_handler)); }
                }
            """),
            "crates/flyw8t-server/src/admin.rs": production("""
                pub fn routes() -> Router {
                    Router::new().route("/admin", get(list).patch(change))
                }
                fn list() {}
            """),
        }
        observed = route_surface(files)
        self.assertEqual(set(observed), {
            "GET /resources/{id}", "POST /resources/{id}",
            "GET /admin", "PATCH /admin", "POST /preview",
        })
        self.assertIn('[feature = "desktop-pilot"]', observed["POST /preview"])
        self.assertIn("admin::list @ crates/flyw8t-server/src/admin.rs", observed["GET /admin"])

    def test_refuses_unknown_router_registrations(self):
        for registration, diagnostic in [
            ('.route("/new", on(MethodFilter::GET, handler))', "unsupported method router"),
            ('.route(PATH, get(handler))', "requires an explicit string literal"),
            ('.nest("/new", subrouter())', "unsupported router registration"),
        ]:
            with self.subTest(registration=registration):
                files = {"crates/flyw8t-server/src/lib.rs": production(
                    f"fn router() -> Router {{ Router::new(){registration} }}"
                )}
                with self.assertRaisesRegex(ValueError, diagnostic):
                    route_surface(files)

    def test_duplicate_and_unmounted_registration(self):
        for code, diagnostic in [
            ('Router::new().route("/x", get(a)).route("/x", get(b))', "duplicate route"),
            ('Router::new() } fn orphan() { Router::new().route("/x", get(a))', "unaccounted"),
        ]:
            with self.subTest(code=code):
                files = {"crates/flyw8t-server/src/lib.rs": production(
                    f"fn router() -> Router {{ {code} }}"
                )}
                with self.assertRaisesRegex(ValueError, diagnostic):
                    route_surface(files)

    def test_nullable_optional_and_shared_handler_choices(self):
        snippet = """
            fn update(form: Form, Json(update): Json<Update>) {
                let op = form.get("op").unwrap_or("");
                match op {
                    "first" | "second" => true,
                    "third" => { let x = "nested"; true }
                    _ => false,
                }
            }
            struct Update {
                #[serde(default)]
                query: Option<Option<String>>,
            }
        """
        path = "crates/flyw8t-server/src/config.rs"
        before = requests_and_commands({path: production(snippet)}, {}, {}, {})
        after = requests_and_commands(
            {path: production(snippet.replace("Option<Option<String>>", "String"))},
            {}, {}, {},
        )
        self.assertNotEqual(before["field:config::Update::query"], after["field:config::Update::query"])
        self.assertEqual(
            {key for key in before if key.startswith("choice:")},
            {f"choice:config::update::op={choice}" for choice in ["first", "second", "third"]},
        )

    def test_catalog_wire_variants_and_public_list_agree(self):
        path = "crates/flyw8t-protocol/src/catalog.rs"
        source = """
            enum Action { #[serde(rename = "net.ping")] Ping { target: String } }
            const CATALOG: &[ActionInfo] = &[ActionInfo { name: "net.ping" }];
        """
        baseline = catalog_surface({path: production(source)})
        self.assertIn("catalog:net.ping", baseline)
        limit = source.replace('"net.ping" }', '"net.ping", max_timeout_secs: 20 }')
        self.assertNotEqual(baseline, catalog_surface({path: production(limit)}))
        changed = source.replace('"net.ping" }', '"net.new" }')
        with self.assertRaisesRegex(ValueError, "differ from published CATALOG"):
            catalog_surface({path: production(changed)})

    def test_ui_controls_come_from_markup(self):
        path = "crates/flyw8t-web/src/pages.rs"
        source = '''
            fn management() {
                view! {
                    <form method="post" action=format!("/devices/{id}/manage")>
                        <input name="setting"/>
                        <button id="save" name="op" value="save">"Save"</button>
                    </form>
                    <a href="/admin/directory">"Directory"</a>
                }
            }
        '''
        controls = ui_surface({path: production(source)})
        expected = {
            "form:POST /devices/{id}/manage", "input[name=setting]",
            "button[id=save]", "button[name=op value=save]", "a[href=/admin/directory]",
        }
        self.assertEqual({key.rsplit("::", 1)[1] for key in controls}, expected)

    def test_raw_strings_nested_comments_and_escaped_newline(self):
        tokens = production(r'''
            fn fake() {
                let text = r##".route("/not-real", get(fake)) "# inside"##;
                /* nested /* .route("/not-real", post(fake)) */ block */
                let joined = "one \
                    two";
            }
        ''')
        self.assertEqual(sum(token == "route" for token in tokens), 0)
        self.assertIn('"one \\\n                    two"', tokens)


if __name__ == "__main__":
    unittest.main()
