use crate::fmt;
use crate::model::*;
use flyw8t_domain::finding::{freshness, Freshness};
use flyw8t_domain::job::{outcome, ExecState, Tone, ALL_STATES};
use flyw8t_protocol::display;
use flyw8t_protocol::terminal::{TerminalAccount, TERMINAL_CONSENT_TIMEOUT};
use flyw8t_protocol::{script::WindowsExecutionAccount, CATALOG};
use leptos::prelude::*;
use time::{Duration, OffsetDateTime};

/// Only the vendored Lucide paths are trusted as SVG markup.
fn icon(name: &str) -> impl IntoView {
    static ICONS: std::sync::LazyLock<std::collections::HashMap<String, String>> =
        std::sync::LazyLock::new(|| {
            serde_json::from_str(include_str!("vendor/console/lucide.json"))
                .expect("valid Lucide icons")
        });
    let paths = ICONS.get(name).map(String::as_str).unwrap_or_default();
    view! {
        <svg class="console-icon" aria-hidden="true" width="18" height="18" viewBox="0 0 24 24"
            fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"
            stroke-linejoin="round" inner_html=paths></svg>
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nav {
    Overview,
    Devices,
    Network,
    Organizations,
    Jobs,
    Scripts,
    Support,
    Audit,
    Admin,
    /// The signed-in user's own settings; reached from the name in the header.
    Account,
}

/// Text for inside a `<textarea>`. Leptos writes a textarea's children without escaping them, so this escapes `&` and
/// `<` itself (enough inside a textarea; the browser decodes them back), so the text can never close the element and
/// become markup. HTML also drops one newline right after the opening tag, so one is added for it to drop.
fn textarea_text(s: &str) -> String {
    format!("\n{}", s.replace('&', "&amp;").replace('<', "&lt;"))
}

fn render(view: impl IntoView + 'static) -> String {
    let owner = Owner::new();
    let html = owner.with(|| view.to_html());
    format!("<!doctype html>{html}")
}

fn head(title: String, refresh: Option<u32>, script: Option<&'static str>) -> impl IntoView {
    let uses_terminal = script == Some("/static/terminal.js");
    view! {
        <head>
            <meta charset="utf-8"/>
            <meta name="viewport" content="width=device-width, initial-scale=1"/>
            <meta name="color-scheme" content="light dark"/>
            {refresh.map(|s| view! { <meta http-equiv="refresh" content=s.to_string()/> })}
            <title>{title}</title>
            <link rel="icon" href="/static/icon.svg?v=lookout-1" type="image/svg+xml"/>
            <link rel="manifest" href="/manifest.webmanifest?v=lookout-1"/>
            <link rel="apple-touch-icon" href="/static/icons/apple-touch-icon.png?v=lookout-1"/>
            <meta name="theme-color" content="#121319"/>
            <meta name="mobile-web-app-capable" content="yes"/>
            <meta name="apple-mobile-web-app-title" content="flyw8t"/>
            {uses_terminal.then(|| view! { <link rel="stylesheet" href="/static/xterm.css"/> })}
            <link rel="stylesheet" href="/static/app.css?v=lookout-1"/>
            {uses_terminal.then(|| view! { <script src="/static/xterm.js" defer=true></script> })}
            {script.map(|src| view! { <script src=src defer=true></script> })}
        </head>
    }
}

pub(crate) fn shell(
    title: &str,
    ctx: &PageCtx,
    active: Nav,
    refresh: Option<u32>,
    body: impl IntoView + 'static,
) -> String {
    shell_with(title, ctx, active, refresh, None, body)
}

fn lookout_mark() -> impl IntoView {
    view! {
        <span class="fw-lookout" aria-hidden="true">
            <img src="/static/console/mark.svg" alt="" width="34" height="34"/>
        </span>
    }
}

fn login_brand(is_alpha: bool) -> impl IntoView {
    view! {
        <h1 class="fw-login-lockup">
            {lookout_mark()}
            <picture class="fw-word">
                <source media="(prefers-color-scheme: dark)" srcset="/static/console/wordmark.svg"/>
                <img src="/static/console/wordmark-ink.svg" width="117" height="35" alt="flyw8t"/>
            </picture>
            {is_alpha.then(alpha_marker)}
        </h1>
    }
}

fn alpha_marker() -> impl IntoView {
    view! { <span class="alpha-marker">"ALPHA"</span> }
}

/// The authenticated page frame. Pages that need JavaScript supply their own script.
fn shell_with(
    title: &str,
    ctx: &PageCtx,
    active: Nav,
    refresh: Option<u32>,
    script: Option<&'static str>,
    body: impl IntoView + 'static,
) -> String {
    console_frame(title, ctx, active, refresh, script, true, body)
}

fn console_frame(
    title: &str,
    ctx: &PageCtx,
    active: Nav,
    refresh: Option<u32>,
    script: Option<&'static str>,
    enhance: bool,
    body: impl IntoView + 'static,
) -> String {
    let mut work = vec![(Nav::Jobs, "/jobs", "Jobs", "ListChecks")];
    if ctx.can_view_scripts {
        work.push((Nav::Scripts, "/scripts", "Scripts", "FileCode2"));
    }
    if ctx.can_support {
        work.push((Nav::Support, "/support", "Support", "LifeBuoy"));
    }
    let mut groups = vec![
        (
            "Fleet",
            vec![
                (Nav::Overview, "/", "Overview", "LayoutDashboard"),
                (Nav::Devices, "/devices", "Devices", "Monitor"),
                (Nav::Network, "/network", "Network", "Network"),
                (
                    Nav::Organizations,
                    "/organizations",
                    "Organizations",
                    "Building2",
                ),
            ],
        ),
        ("Work", work),
    ];
    if ctx.role == flyw8t_domain::Role::HostedViewer.as_str() {
        let mut hosted = Vec::new();
        if ctx.can_enroll {
            hosted.push((
                Nav::Devices,
                "/workspace-devices",
                "Workspace devices",
                "Monitor",
            ));
        }
        if ctx.can_support {
            hosted.push((Nav::Support, "/support", "Support", "LifeBuoy"));
        }
        groups = vec![("Work", hosted)];
    }
    if ctx.is_admin {
        groups.push((
            "Control",
            vec![
                (Nav::Audit, "/audit", "Audit", "ScrollText"),
                (Nav::Admin, "/admin", "Administration", "Settings2"),
            ],
        ));
    }
    let active_route = groups
        .iter()
        .find_map(|(_, items)| items.iter().find(|(nav, _, _, _)| *nav == active).copied());
    let family = (!ctx.family.is_empty()).then(|| {
        let links = ctx
            .family
            .iter()
            .map(|l| {
                view! {
                    <a href=l.url.clone() rel="noopener noreferrer" aria-label=l.label.clone()>
                        {icon("Globe")}<span>{l.label.clone()}</span>
                    </a>
                }
            })
            .collect_view();
        view! { <section class="console-links"><h3>"External links"</h3>{links}</section> }
    });
    let nav = groups
        .into_iter()
        .filter(|(_, items)| !items.is_empty())
        .map(|(group, items)| {
            let links = items
                .into_iter()
                .map(|(n, href, label, glyph)| {
                    let current = (n == active).then_some("page");
                    view! {
                        <a href=href class="side-item" aria-current=current aria-label=label title=label>
                            {icon(glyph)}<span class="console-collapse">{label}</span>
                        </a>
                    }
                })
                .collect_view();
            view! { <div class="console-nav-group"><span class="console-nav-label">{group}</span>{links}</div> }
        })
        .collect_view();
    let version = format!("Flyw8t Server {}", ctx.version);
    let flash = ctx.flash.clone().map(|f| {
        let class = if f.ok {
            "console-flash flash ok"
        } else {
            "console-flash flash bad"
        };
        view! { <div class=class role="status">{f.message}</div> }
    });
    let user = ctx.user_name.clone();
    let profile_label = format!("{user}, profile");
    let avatar = user
        .chars()
        .next()
        .unwrap_or('?')
        .to_uppercase()
        .to_string();
    let role = ctx.role;
    let csrf = ctx.csrf.clone();
    let account_current = (active == Nav::Account).then_some("page");
    let title_text = title.to_string();
    let parent = active_route.filter(|(_, _, label, _)| *label != title);
    render(view! {
        <html lang="en">
            {head(format!("{title} · flyw8t"), refresh, script)}
            <body class="app console-shell" data-user-id=ctx.user_id.to_string()>
                <a class="skip" href="#main">"Skip to content"</a>
                <aside id="console-sidebar" class="console-sidebar" aria-label="Workspace">
                    <a class="brand console-brand" href="/" aria-label="flyw8t home">
                        {lookout_mark()}
                        <span class="fw-word console-collapse">
                            <img src="/static/console/wordmark.svg" alt="" width="117" height="35"/>
                        </span>
                        {ctx.is_alpha.then(alpha_marker)}
                    </a>
                    <nav class="console-routes" aria-label="Main">
                        {nav}
                        <div class="console-nav-group console-pins">
                            <span class="console-nav-label">"Favorites"</span>
                            <div data-console-favorites=""></div>
                        </div>
                    </nav>
                    <details class="console-profile">
                        <summary aria-label=profile_label>
                            <span class="console-avatar" aria-hidden="true">{avatar}</span>
                            <span class="console-profile-name console-collapse"><strong>{user}</strong><small>{role}</small></span>
                            <span class="console-collapse">{icon("ChevronsUpDown")}</span>
                        </summary>
                        <div class="console-profile-panel">
                            <button type="button" data-console-open="console-preferences" hidden=true>{icon("SlidersHorizontal")}"Preferences"</button>
                            <a href="/account" aria-current=account_current>{icon("UserRound")}"Your account"</a>
                            <form method="post" action="/logout">
                                <input type="hidden" name="csrf" value=csrf/>
                                <button type="submit">{icon("LogOut")}"Sign out"</button>
                            </form>
                        </div>
                    </details>
                </aside>
                <div class="console-backdrop" data-console-backdrop="" hidden=true></div>
                <div class="console-space">
                    <header class="top console-bar">
                        <div class="console-location">
                            <button class="ghost" type="button" data-console-rail="" aria-controls="console-sidebar"
                                aria-expanded="true" aria-label="Toggle navigation" title="Toggle navigation" hidden=true>{icon("PanelLeft")}</button>
                            {parent.map(|(_, href, label, _)| view! {
                                <a class="console-parent" href=href>{label}</a>
                                <span class="console-parent" aria-hidden="true">{icon("ChevronRight")}</span>
                            })}
                            <span class="console-location-title" title=title_text.clone()>{title_text.clone()}</span>
                        </div>
                        <div class="console-tools">
                            <button class="console-search" type="button" data-console-search="" hidden=true aria-label="Search devices or actions"
                                aria-haspopup="dialog">{icon("Search")}<span>"Find devices or actions…"</span><kbd data-console-key="">"Ctrl K"</kbd></button>
                            <button class="ghost" type="button" data-console-open="console-shortcuts" aria-label="Keyboard shortcuts"
                                title="Keyboard shortcuts" hidden=true>{icon("CircleHelp")}</button>
                        </div>
                    </header>
                    <main id="main" tabindex="-1">
                        {flash}
                        {body}
                    </main>
                    <footer class="console-footer">
                        <details>
                            <summary>"Privacy notice"</summary>
                            <p>"This console uses a session cookie to keep you signed in. Your browser stores favorites and display preferences on this device."</p>
                            <p>"The server stores device inventory, job results and activity records. People with the appropriate permissions can review them. During remote desktop sessions the server relays screen images and can read input."</p>
                            <p>"Ask your administrator about access, retention and deletion for this installation."</p>
                        </details>
                        <span>{version}</span>
                    </footer>
                </div>
                <dialog id="console-palette" class="console-dialog" aria-label="Find devices and actions">
                    <div class="palette-input">
                        {icon("Search")}
                        <input type="search" id="palette-query" maxlength="100" autocomplete="off"
                            placeholder="Find devices or actions…" aria-label="Find devices or actions"
                            role="combobox" aria-controls="palette-results" aria-expanded="true"
                            aria-autocomplete="list" spellcheck="false"/>
                        <button type="button" class="ghost" aria-label="Close search">{icon("X")}</button>
                    </div>
                    <p class="palette-status" role="status"></p>
                    <div id="palette-results" role="listbox" aria-label="Results"></div>
                </dialog>
                <dialog id="console-preferences" class="console-dialog" aria-labelledby="console-preferences-title">
                    <form method="dialog">
                        <header><h2 id="console-preferences-title">"Preferences"</h2>
                            <button class="ghost" value="close" aria-label="Close preferences">{icon("X")}</button></header>
                        <div class="console-dialog-body">
                            <label class="inline"><input type="checkbox" data-console-hide-artwork=""/>"Hide device artwork"</label>
                                {family}
                        </div>
                    </form>
                </dialog>
                <dialog id="console-shortcuts" class="console-dialog" aria-labelledby="console-shortcuts-title">
                    <form method="dialog">
                        <header><h2 id="console-shortcuts-title">"Keyboard shortcuts"</h2>
                            <button class="ghost" value="close" aria-label="Close keyboard shortcuts">{icon("X")}</button></header>
                        <dl class="console-dialog-body">
                            <div><dt>"Search devices and actions"</dt><dd><kbd data-console-key="">"Ctrl K"</kbd></dd></div>
                            <div><dt>"Open Terminal on the selected device"</dt><dd><kbd>"T"</kbd></dd></div>
                            <div><dt>"Open the script picker on the selected device"</dt><dd><kbd>"R"</kbd></dd></div>
                        </dl>
                    </form>
                </dialog>
                {enhance.then(|| view! {
                    <script src="/static/console.js" integrity=crate::CONSOLE_INTEGRITY.as_str() defer=true></script>
                })}
            </body>
        </html>
    })
}

fn badge(tone: Tone, label: &str) -> impl IntoView {
    let class = match tone {
        Tone::Succeeded => "badge good",
        Tone::Failed => "badge bad",
        Tone::Unknown => "badge unknown",
        Tone::InProgress => "badge busy",
        Tone::Neutral => "badge neutral",
    };
    view! { <span class=class>{label.to_string()}</span> }
}

fn connection_badge(c: &Connection, now: OffsetDateTime) -> impl IntoView {
    match c {
        Connection::Connected { since } => {
            let title = format!("Live connection since {}", fmt::timestamp(*since));
            view! { <span class="badge good" title=title>"Connected · live"</span> }.into_any()
        }
        Connection::Disconnected { last_seen: Some(t) } => {
            let title = format!("Last authenticated message {}", fmt::timestamp(*t));
            let label = format!("Offline · seen {}", fmt::ago(now, *t));
            view! { <span class="badge neutral" title=title>{label}</span> }.into_any()
        }
        Connection::Disconnected { last_seen: None } | Connection::NeverConnected => {
            view! { <span class="badge neutral">"Never connected"</span> }.into_any()
        }
    }
}

pub(crate) fn time_cell(now: OffsetDateTime, t: OffsetDateTime) -> impl IntoView {
    view! { <time datetime=fmt::iso(t) title=fmt::timestamp(t)>{fmt::ago(now, t)}</time> }
}

fn opt_time(now: OffsetDateTime, t: Option<OffsetDateTime>) -> impl IntoView {
    match t {
        Some(t) => time_cell(now, t).into_any(),
        None => view! { <span class="muted">"—"</span> }.into_any(),
    }
}

/// A share in use, with its bar. Green below 75%, amber to 90%, red above.
fn usage(percent: u8, label: String, detail: String) -> impl IntoView {
    view! {
        <div class="usage">
            <span class="fig">{format!("{percent}%")}</span>
            <meter min="0" max="100" low="75" high="90" optimum="0" value=percent.to_string() aria-label=label></meter>
            <span class="muted small">{detail}</span>
        </div>
    }
}

/// Percent-encodes a query-string value.
pub(crate) fn query_value(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// The device list with these filters, in `sort` order.
fn devices_href(f: &DeviceFilter, sort: &str) -> String {
    let mut q = Vec::new();
    if !f.q.is_empty() {
        q.push(format!("q={}", query_value(&f.q)));
    }
    if let Some(o) = f.organization {
        q.push(format!("org={o}"));
    }
    for (k, v) in [
        ("tag", &f.tag),
        ("connection", &f.connection),
        ("status", &f.status),
    ] {
        if !v.is_empty() {
            q.push(format!("{k}={}", query_value(v)));
        }
    }
    if f.attention {
        q.push("attention=1".into());
    }
    if !sort.is_empty() {
        q.push(format!("sort={sort}"));
    }
    if q.is_empty() {
        "/devices".into()
    } else {
        format!("/devices?{}", q.join("&"))
    }
}

fn concern_badge(c: &Concern) -> impl IntoView {
    let (class, label) = match c {
        Concern::NeverConnected => ("badge neutral", "Never connected".to_string()),
        Concern::LongOffline { days } => ("badge unknown", format!("Offline {days} d")),
        Concern::DiskNearlyFull {
            mount_point,
            used_percent,
        } => ("badge bad", format!("{mount_point} {used_percent}% full")),
        Concern::StaleInventory { days } => ("badge unknown", format!("Inventory {days} d old")),
        Concern::NoInventory { days } => {
            ("badge unknown", format!("Connected {days} d, no inventory"))
        }
    };
    view! { <li><span class=class>{label}</span></li> }
}

fn job_table(rows: Vec<JobRow>, now: OffsetDateTime, show_device: bool) -> impl IntoView {
    if rows.is_empty() {
        return view! { <p class="empty">"No jobs yet."</p> }.into_any();
    }
    let body = rows
        .into_iter()
        .map(|j| {
            let o = outcome(j.state, j.verification);
            let href = format!("/jobs/{}", j.id);
            let device = show_device.then(|| {
                let dhref = format!("/devices/{}", j.device_id);
                view! { <td data-label="Device"><a href=dhref>{j.hostname.clone()}</a></td> }
            });
            view! {
                <tr>
                    <td data-label="Job"><a href=href class="mono">{fmt::short_id(j.id)}</a></td>
                    {device}
                    <td data-label="Action"><span class="mono">{j.action.clone()}</span>" "<span class="muted">{j.params.clone()}</span></td>
                    <td data-label="Outcome">{badge(o.tone, o.label)}</td>
                    <td data-label="Requested">{time_cell(now, j.created_at)}" · "{j.requested_by.clone()}</td>
                </tr>
            }
        })
        .collect_view();
    let device_head = show_device.then(|| view! { <th scope="col">"Device"</th> });
    view! {
        <table class="list">
            <thead><tr><th scope="col">"Job"</th>{device_head}<th scope="col">"Action"</th><th scope="col">"Outcome"</th><th scope="col">"Requested"</th></tr></thead>
            <tbody>{body}</tbody>
        </table>
    }
    .into_any()
}

// ---------------------------------------------------------------------------------------

/// The sign-in page. `login_token` is the value of the sign-in cookie set with it (login CSRF).
pub fn login_page(
    error: Option<String>,
    no_admin: bool,
    login_token: &str,
    oidc: bool,
    is_alpha: bool,
) -> String {
    let note = no_admin.then(|| {
        view! {
            <p class="flash bad">
                "No administrator account exists yet. Set FLYW8T_BOOTSTRAP_ADMIN_EMAIL and FLYW8T_BOOTSTRAP_ADMIN_PASSWORD and restart the server."
            </p>
        }
    });
    let err = error.map(|e| view! { <p class="flash bad" role="alert">{e}</p> });
    let login_token = login_token.to_string();
    render(view! {
        <html lang="en">
            {head("Sign in · flyw8t".into(), None, None)}
            <body class="login">
                <main class="card narrow">
                    {login_brand(is_alpha)}
                    <p class="muted">"Lightweight agents. Heavyweight control."</p>
                    {note}
                    {err}
                    <form method="post" action="/login" class="stack">
                        <input type="hidden" name="login_csrf" value=login_token/>
                        <label>"Email"<input type="email" name="email" autocomplete="username" required=true autofocus=true/></label>
                        <label>"Password"<input type="password" name="password" autocomplete="current-password" required=true/></label>
                        <button type="submit">"Sign in"</button>
                    </form>
                    {oidc.then(|| view! { <p><a href="/login/oidc">"Sign in with your organization"</a></p> })}
                    <p><a href="/login/passkey">"Sign in with a passkey"</a></p>
                </main>
            </body>
        </html>
    })
}

/// Signing in with a passkey. `login_token` is the sign-in cookie's value; the ceremony form carries it as its CSRF token.
pub fn passkey_sign_in_page(
    ceremony: WebAuthnCeremony,
    login_token: &str,
    is_alpha: bool,
) -> String {
    render(view! {
        <html lang="en">
            {head("Sign in with a passkey · flyw8t".into(), None, Some("/static/passkey.js"))}
            <body class="login">
                <main class="card narrow">
                    {login_brand(is_alpha)}
                    <p class="muted">"Your browser or security key shows the passkeys it holds for this console. Choose yours, then unlock it."</p>
                    {ceremony_form(ceremony, login_token.to_string(), (), "Sign in with a passkey")}
                    <p class="muted">"A security key added only for confirmations, without a passkey stored on it, cannot be offered here: sign in with your password."</p>
                    <p><a href="/login">"Sign in with your password instead"</a></p>
                </main>
            </body>
        </html>
    })
}

pub fn overview_page(ctx: &PageCtx, o: Overview) -> String {
    let now = ctx.now;
    let attention = (!o.attention.is_empty()).then(|| {
        let rows = o.attention.clone();
        view! {
            <section>
                <h2>"Needs attention"</h2>
                <p class="muted">"Jobs whose outcome could not be proven, or that failed, in the last 24 hours."</p>
                {job_table(rows, now, true)}
            </section>
        }
    });
    // First run: until a device is enrolled, say what to do next instead of showing an empty console.
    let setup = (o.devices_total == 0).then(|| {
        if !ctx.can_enroll {
            return view! { <p class="empty">"No devices are enrolled in your organizations yet. An administrator or technician enrolls them."</p> }.into_any();
        }
        let have_org = !o.organizations.is_empty();
        let org_step = if have_org {
            view! { <li class="done"><strong>"Create an organization"</strong><p class="muted">"Done. Every device belongs to one."</p></li> }.into_any()
        } else if ctx.is_admin {
            view! { <li><strong><a href="/organizations">"Create an organization"</a></strong><p class="muted">"Every device belongs to one: a customer, or your own company."</p></li> }.into_any()
        } else {
            view! { <li><strong>"Ask an administrator to create an organization and assign you to it"</strong></li> }.into_any()
        };
        let token_step = if have_org {
            enrollment_navigation(ctx, &o.organizations, None).into_any()
        } else {
            view! { <strong>"Enroll a Windows device"</strong> }.into_any()
        };
        view! {
            <section class="card">
                <h2>"Enroll your first device"</h2>
                <ol class="setup">
                    {org_step}
                    <li>{token_step}<p class="muted">"Download the Windows agent and create a token in the organization that will manage the device."</p></li>
                    <li><strong>"Run the agent on the device"</strong><p class="muted">"In an elevated PowerShell on the Windows device, run the commands shown with the token. The device appears under Devices as soon as it connects."</p></li>
                </ol>
            </section>
        }
        .into_any()
    });
    let device_attention = (o.devices_total > 0).then(|| {
        let total = o.device_attention_total;
        let partial = o.devices_truncated.then(|| view! { <p class="muted small">{format!("The fleet is larger than these figures cover: only the first {DEVICE_SCAN_LIMIT} devices by name were examined.")}</p> });
        let content = if o.device_attention.is_empty() && o.devices_truncated {
            // Not an all-clear: part of the fleet was not looked at.
            view! { <p class="empty">"No concerns among the devices examined. The rest of the fleet was not examined."</p> }.into_any()
        } else if o.device_attention.is_empty() {
            view! { <p class="empty">"Nothing to report: every device has been heard from within a week, none reports a nearly full disk, and every connected device has sent inventory lately."</p> }.into_any()
        } else {
            let rows = o
                .device_attention
                .iter()
                .map(|a| {
                    let href = format!("/devices/{}", a.device.id);
                    let reasons = a.concerns.iter().map(concern_badge).collect_view();
                    let reported = match &a.device.health {
                        Some(h) => time_cell(now, h.collected_at).into_any(),
                        None => view! { <span class="muted">"no inventory"</span> }.into_any(),
                    };
                    view! {
                        <tr>
                            <td data-label="Device"><a href=href><strong>{a.device.name().to_string()}</strong></a><div class="muted small">{a.device.organization.name.clone()}</div></td>
                            <td data-label="Why"><ul class="reasons">{reasons}</ul></td>
                            <td data-label="Inventory from">{reported}</td>
                        </tr>
                    }
                })
                .collect_view();
            let more = (total > o.device_attention.len() as i64).then(|| {
                view! { <p><a href="/devices?attention=1">{format!("All {total} devices needing attention →")}</a></p> }
            });
            view! {
                <table class="list">
                    <thead><tr><th scope="col">"Device"</th><th scope="col">"Why"</th><th scope="col">"Inventory from"</th></tr></thead>
                    <tbody>{rows}</tbody>
                </table>
                {more}
            }
            .into_any()
        };
        // Out of every active device, not only those on the versions listed.
        let known = o.devices_total;
        let versions = o
            .agent_versions
            .iter()
            .map(|(v, n)| {
                let label = v.clone().unwrap_or_else(|| "not reported".into());
                let aria = format!("{n} of {known} devices on {label}");
                view! {
                    <li>
                        <span class="mono">{label}</span>
                        <meter min="0" max=known.to_string() value=n.to_string() aria-label=aria></meter>
                        <span class="fig">{*n}</span>
                    </li>
                }
            })
            .collect_view();
        view! {
            <div class="grid">
                <section class="card">
                    <h2>"Devices needing attention"</h2>
                    <p class="muted">{format!("Not heard from for {OFFLINE_ATTENTION_DAYS} days or more, never connected, a fixed disk at {DISK_NEARLY_FULL_PERCENT}% or more, or connected with no inventory received for {STALE_INVENTORY_DAYS} days. Disk figures are what each device last reported, not live.")}</p>
                    {partial}
                    {content}
                </section>
                <section class="card">
                    <h2>"Agent versions"</h2>
                    <p class="muted">{format!("What each active device reported when it last connected, however long ago that was. This server is {}.", ctx.version)}</p>
                    <ul class="bars">{versions}</ul>
                </section>
            </div>
        }
    });
    let attention_class = if o.device_attention_total > 0 {
        "tile unknown"
    } else {
        "tile"
    };
    let body = view! {
        <h1>"Overview"</h1>
        {setup}
        <div class="tiles">
            <a class="tile" href="/devices?connection=connected"><span class="num">{o.devices_connected}</span>" of "{o.devices_total}" devices connected now"</a>
            <a class=attention_class href="/devices?attention=1"><span class="num">{o.device_attention_total}</span>" devices need attention"</a>
            <a class="tile" href="/jobs?state=running"><span class="num">{o.jobs_in_flight}</span>" queued or running"</a>
            <a class="tile" href="/jobs?state=completed"><span class="num">{o.jobs_succeeded_24h}</span>" verified successes (24 h)"</a>
            <a class="tile bad" href="/jobs?state=failed"><span class="num">{o.jobs_failed_24h}</span>" failed (24 h)"</a>
            <a class="tile unknown" href="/jobs?state=outcome_unknown"><span class="num">{o.jobs_unknown}</span>" outcome unknown"</a>
        </div>
        {device_attention}
        {attention}
        <section>
            <h2>"Recent jobs"</h2>
            {job_table(o.recent, now, true)}
        </section>
    };
    shell("Overview", ctx, Nav::Overview, Some(30), body)
}

fn tag_chips(tags: &[String]) -> impl IntoView {
    tags.iter()
        .map(|t| {
            let href = format!("/devices?tag={t}");
            view! { " " <a class="tag" href=href>{t.clone()}</a> }
        })
        .collect_view()
}

fn enrollment_navigation(
    ctx: &PageCtx,
    orgs: &[OrgRef],
    selected: Option<uuid::Uuid>,
) -> Option<AnyView> {
    if !ctx.can_enroll {
        return None;
    }
    let org = match orgs {
        [only] => Some(only),
        _ => orgs.iter().find(|org| Some(org.id) == selected),
    };
    let enroll_url = |org: &OrgRef| format!("/organizations/{}#enroll-device", org.id);
    if let Some(org) = org {
        return Some(
            view! {
                <a class="button" href=enroll_url(org)>"Enroll a Windows device"</a>
            }
            .into_any(),
        );
    }
    if orgs.is_empty() {
        return ctx.is_admin.then(|| {
            let link = view! {
                <a class="button" href="/organizations">"Create an organization to enroll a device"</a>
            };
            link.into_any()
        });
    }
    let choices = orgs
        .iter()
        .map(|org| {
            view! {
                <li><a href=enroll_url(org)>{org.name.clone()}</a></li>
            }
        })
        .collect_view();
    Some(
        view! {
            <details class="setup-card">
                <summary>"Enroll a Windows device"</summary>
                <p>"Choose the organization that will manage this device."</p>
                <ul>{choices}</ul>
            </details>
        }
        .into_any(),
    )
}

pub fn devices_page(
    ctx: &PageCtx,
    rows: Vec<DeviceRow>,
    filter: DeviceFilter,
    orgs: Vec<OrgRef>,
    tags: Vec<String>,
) -> String {
    let now = ctx.now;
    let enroll = enrollment_navigation(ctx, &orgs, filter.organization);
    let org_options = orgs
        .into_iter()
        .map(|o| {
            let selected = filter.organization == Some(o.id);
            view! { <option value=o.id.to_string() selected=selected>{o.name}</option> }
        })
        .collect_view();
    // Also in the column headings, which a narrow screen does not show.
    let sort_options = [
        ("", "By name"),
        ("seen", "Longest silent first"),
        ("disk", "Fullest disk first"),
    ]
    .into_iter()
    .map(|(v, l)| {
        let selected = filter.sort == v;
        view! { <option value=v selected=selected>{l}</option> }
    })
    .collect_view();
    let conn_options = [
        ("", "Any connection"),
        ("connected", "Connected now"),
        ("offline", "Not connected"),
    ]
    .into_iter()
    .map(|(v, l)| {
        let selected = filter.connection == v;
        view! { <option value=v selected=selected>{l}</option> }
    })
    .collect_view();
    let tag_options = tags
        .into_iter()
        .map(|t| {
            let selected = filter.tag == t;
            view! { <option value=t.clone() selected=selected>{t.clone()}</option> }
        })
        .collect_view();
    let status_options = [
        ("", "Active"),
        ("retired", "Retired"),
        ("all", "Active and retired"),
    ]
    .into_iter()
    .map(|(v, l)| {
        let selected = filter.status == v;
        view! { <option value=v selected=selected>{l}</option> }
    })
    .collect_view();
    let count = rows.len();
    // Selecting devices is offered only to someone who can do something with them.
    let pick = ctx.can_manage_devices || ctx.can_run || ctx.can_retire;
    let shown: Vec<String> = rows.iter().map(|d| d.id.to_string()).collect();
    let table = if rows.is_empty() {
        view! { <p class="empty">"No devices match."</p> }.into_any()
    } else {
        let body = rows
            .into_iter()
            .map(|d| {
                let href = format!("/devices/{}", d.id);
                let retired = d.retired.then(|| view! { " " <span class="badge neutral">"retired"</span> });
                let host = d.display_name.is_some().then(|| view! { <div class="muted small mono">{d.hostname.clone()}</div> });
                let label = format!("Select {}", d.name());
                let check = pick.then(|| view! {
                    <td class="pick"><input type="checkbox" name="device" value=d.id.to_string() aria-label=label/></td>
                });
                let dash = || view! { <span class="muted">"—"</span> }.into_any();
                let disk = match d.health.as_ref().and_then(|h| h.fullest_disk.as_ref()) {
                    Some(k) => usage(
                        k.used_percent(),
                        format!("{} used", k.mount_point),
                        format!("{} · {} free", k.mount_point, fmt::bytes(k.available_bytes)),
                    )
                    .into_any(),
                    None => dash(),
                };
                let memory = match &d.health {
                    Some(h) if h.memory_total_bytes > 0 => usage(
                        h.memory_used_percent(),
                        "Memory used".into(),
                        format!("{} free of {}", fmt::bytes(h.memory_available_bytes), fmt::bytes(h.memory_total_bytes)),
                    )
                    .into_any(),
                    _ => dash(),
                };
                // Device-reported figures always say how old they are.
                let reported = d.health.as_ref().map(|h| {
                    view! { <div class="muted small">"reported "{time_cell(now, h.collected_at)}</div> }
                });
                view! {
                    <tr>
                        {check}
                        <td data-label="Device"><a href=href><strong>{d.name().to_string()}</strong></a>{retired}{host}{tag_chips(&d.tags)}</td>
                        <td data-label="Organization">{d.organization.name.clone()}{d.site.clone().map(|s| format!(" / {s}"))}</td>
                        <td data-label="Connection">{connection_badge(&d.connection, now)}</td>
                        <td data-label="Fullest disk">{disk}</td>
                        <td data-label="Memory">{memory}</td>
                        <td data-label="System">{d.os.clone().unwrap_or_else(|| "—".into())}<div class="muted small mono">{d.agent_version.clone().map(|v| format!("agent {v}")).unwrap_or_else(|| "agent —".into())}</div>{reported}</td>
                    </tr>
                }
            })
            .collect_view();
        let pick_head = pick
            .then(|| view! { <th scope="col" class="pick"><span class="sr">"Select"</span></th> });
        // The three orders, as links in the headings they sort by.
        let sorted = |sort: &'static str, dir: &'static str| (filter.sort == sort).then_some(dir);
        let table = view! {
            <table class="list">
                <thead><tr>
                    {pick_head}
                    <th scope="col" aria-sort=sorted("", "ascending")><a href=devices_href(&filter, "") title="Sort by name">"Device"</a></th>
                    <th scope="col">"Organization"</th>
                    <th scope="col" aria-sort=sorted("seen", "ascending")><a href=devices_href(&filter, "seen") title="Longest silent first">"Connection"</a></th>
                    <th scope="col" aria-sort=sorted("disk", "descending")><a href=devices_href(&filter, "disk") title="Fullest first">"Fullest disk"</a></th>
                    <th scope="col">"Memory"</th>
                    <th scope="col">"System"</th>
                </tr></thead>
                <tbody>{body}</tbody>
            </table>
        };
        if pick {
            let tag_ops = ctx.can_manage_devices.then(|| view! {
                <label>"Tag"<input type="text" name="tag" maxlength="40" placeholder="kiosk" pattern="[A-Za-z0-9][A-Za-z0-9._:\\-]*"/></label>
                <button type="submit" name="op" value="tag-add" class="secondary">"Add tag"</button>
                <button type="submit" name="op" value="tag-remove" class="link">"Remove tag"</button>
            });
            let run = ctx.can_run.then(|| view! { <button type="submit" name="op" value="run" class="secondary">"Run a diagnostic…"</button> });
            let retire = ctx.can_retire.then(|| view! { <button type="submit" name="op" value="retire" class="bad">"Retire…"</button> });
            let all_label = format!("All {count} shown");
            view! {
                <form method="post" action="/devices/bulk" class="bulk">
                    <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                    // "All shown" means exactly these rows, not the filter run again later.
                    {shown.into_iter().map(|id| view! { <input type="hidden" name="shown" value=id/> }).collect_view()}
                    <div class="bulkbar" role="group" aria-label="Selected devices">
                        <label class="inline"><input type="checkbox" name="all" value="1"/>{all_label}</label>
                        <span class="muted small">"or tick devices below, then:"</span>
                        {tag_ops}
                        {run}
                        {retire}
                    </div>
                    {table}
                </form>
            }
            .into_any()
        } else {
            table.into_any()
        }
    };
    let body = view! {
        <div class="workspace-heading"><h1>"Devices"</h1>{enroll}</div>
        <form method="get" action="/devices" class="filters" role="search">
            <input type="search" name="q" value=filter.q.clone() placeholder="Search name, hostname or tag" aria-label="Search name, hostname or tag" accesskey="s" autofocus=true/>
            <select name="org" aria-label="Organization"><option value="">"All organizations"</option>{org_options}</select>
            <select name="tag" aria-label="Tag"><option value="">"Any tag"</option>{tag_options}</select>
            <select name="connection" aria-label="Connection">{conn_options}</select>
            <select name="status" aria-label="Status">{status_options}</select>
            <label class="inline"><input type="checkbox" name="attention" value="1" checked=filter.attention/>"Needs attention"</label>
            <select name="sort" aria-label="Order">{sort_options}</select>
            <button type="submit">"Filter"</button>
        </form>
        <p class="muted">{format!("{count} device(s). Connection state is live; disk, memory and system are what each device last reported, with its age.")}{(count >= DEVICE_PAGE_LIMIT).then(|| format!(" Only the first {DEVICE_PAGE_LIMIT} are shown: narrow the filters to see the rest."))}</p>
        {table}
    };
    shell("Devices", ctx, Nav::Devices, None, body)
}

fn inventory_section(inv: Option<InventoryView>, now: OffsetDateTime) -> impl IntoView {
    let Some(inv) = inv else {
        return view! {
            <section class="device-section">
                <h2>"Inventory"</h2>
                <p class="muted">"The device has not reported inventory yet."</p>
            </section>
        }
        .into_any();
    };
    let r = inv.report;
    let fresh = freshness(r.collected_at, now, Duration::hours(7), Duration::days(2));
    let fresh_badge = match fresh {
        Freshness::Fresh => view! { <span class="badge good">"Fresh"</span> }.into_any(),
        Freshness::Aging => view! { <span class="badge neutral">"Aging"</span> }.into_any(),
        Freshness::Stale => view! { <span class="badge bad">"Stale"</span> }.into_any(),
    };
    let os = [r.os.long_version.clone(), r.os.name.clone()]
        .into_iter()
        .flatten()
        .next()
        .unwrap_or_else(|| r.os.family.clone());
    let disks = r
        .disks
        .iter()
        .map(|d| {
            let used = d.total_bytes.saturating_sub(d.available_bytes);
            let pct = (used.saturating_mul(100))
                .checked_div(d.total_bytes)
                .unwrap_or(0);
            let name = format!("{} ({})", d.mount_point, d.file_system);
            let figures = format!(
                "{} free of {} ({pct}% used)",
                fmt::bytes(d.available_bytes),
                fmt::bytes(d.total_bytes)
            );
            let aria = format!("{} used", d.mount_point);
            view! {
                <li>
                    <span>{name}</span>
                    <meter min="0" max="100" low="75" high="90" optimum="0" value=pct.to_string() aria-label=aria></meter>
                    <span>{figures}</span>
                </li>
            }
        })
        .collect_view();
    let nics = r
        .network
        .iter()
        .filter(|n| !n.addresses.is_empty())
        .map(|n| {
            let label = format!(
                "{}: {}{}",
                n.name,
                n.addresses.join(", "),
                n.mac
                    .as_ref()
                    .map(|m| format!(" · {m}"))
                    .unwrap_or_default()
            );
            view! { <li>{label}</li> }
        })
        .collect_view();
    let provenance = format!(
        "Reported by the device, collected {} ({}), received {} via {}. Cached, not live.",
        fmt::timestamp(r.collected_at),
        fmt::ago(now, r.collected_at),
        fmt::timestamp(inv.received_at),
        if inv.source == "job" {
            "a system.info job"
        } else {
            "periodic inventory"
        },
    );
    view! {
        <section class="device-section">
            <h2>"Inventory " {fresh_badge}</h2>
            <p class="muted small">{provenance}</p>
            <dl class="facts">
                <dt>"Hostname"</dt><dd>{r.hostname.clone()}</dd>
                <dt>"Operating system"</dt><dd>{os}" · "{r.os.arch.clone()}</dd>
                <dt>"Kernel"</dt><dd>{r.os.kernel_version.clone().unwrap_or_else(|| "—".into())}</dd>
                <dt>"CPU"</dt><dd>{r.hardware.cpu_model.clone().unwrap_or_else(|| "unknown".into())}{format!(" · {} logical cores", r.hardware.cpu_logical_cores)}</dd>
                <dt>"Memory"</dt><dd>{format!("{} total, {} available", fmt::bytes(r.hardware.memory_total_bytes), fmt::bytes(r.hardware.memory_available_bytes))}</dd>
                <dt>"Uptime"</dt><dd>{format!("{} (at collection)", fmt::duration_secs(r.uptime_secs))}</dd>
                <dt>"Disks"</dt><dd><ul class="plain disks">{disks}</ul></dd>
                <dt>"Network"</dt><dd><ul class="plain">{nics}</ul></dd>
            </dl>
        </section>
    }
    .into_any()
}

/// One form per catalog action, posting to `url` with `hidden` fields added.
fn action_forms(
    ctx: &PageCtx,
    url: String,
    hidden: Vec<(&'static str, String)>,
    button: &'static str,
) -> impl IntoView {
    CATALOG
        .iter()
        .map(|a| {
            let params = a
                .params
                .iter()
                .map(|p| match *p {
                    "target" => view! { <label>"Host or IP"<input type="text" name="target" required=true maxlength="253" placeholder="8.8.8.8" pattern="[A-Za-z0-9.:\\-]+"/></label> }.into_any(),
                    "limit" => view! { <label>"How many"<input type="number" name="limit" value="15" min="1" max="50"/></label> }.into_any(),
                    _ => ().into_any(),
                })
                .collect_view();
            let hidden = hidden
                .iter()
                .map(|(k, v)| view! { <input type="hidden" name=*k value=v.clone()/> })
                .collect_view();
            view! {
                <form method="post" action=url.clone() class="action">
                    <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                    <input type="hidden" name="action" value=a.name/>
                    {hidden}
                    <div>
                        <strong>{a.title}</strong>" "<span class="mono muted">{a.name}</span>
                        <p class="muted">{a.description}</p>
                    </div>
                    {params}
                    <button type="submit" aria-label=format!("{button} {}", a.title)>{button}</button>
                </form>
            }
        })
        .collect_view()
}

fn run_forms(
    ctx: &PageCtx,
    device_id: uuid::Uuid,
    connected: bool,
    retired: bool,
) -> impl IntoView {
    if !ctx.can_run {
        return view! { <p class="muted">"Your role cannot run diagnostics."</p> }.into_any();
    }
    if retired {
        return view! { <p class="muted">"This device is retired; it cannot run jobs."</p> }
            .into_any();
    }
    let note = if connected {
        "Read-only diagnostics. Jobs are sent to the connected agent."
    } else {
        "Read-only diagnostics queue for up to 15 minutes while the agent is offline."
    };
    view! {
        <p class="muted small">{note}</p>
        <div class="device-diagnostics">{action_forms(ctx, format!("/devices/{device_id}/jobs"), vec![], "Run")}</div>
    }
    .into_any()
}

/// Workstation details and remote desktop policy.
fn manage_section(ctx: &PageCtx, d: &DeviceDetail) -> impl IntoView {
    if !ctx.can_manage_devices {
        return ().into_any();
    }
    let id = d.row.id;
    let edit = ctx.can_manage_devices.then(|| {
        let site_options = d
            .sites
            .iter()
            .map(|s| {
                let selected = d.site_id == Some(s.id);
                view! { <option value=s.id.to_string() selected=selected>{s.name.clone()}</option> }
            })
            .collect_view();
        view! {
            <form method="post" action=format!("/devices/{id}/edit") class="stack">
                <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                <div class="cols">
                    <label>"Name (blank shows the hostname)"<input type="text" name="display_name" maxlength="200" value=d.row.display_name.clone().unwrap_or_default() placeholder=d.row.hostname.clone()/></label>
                    <label>"Site"<select name="site"><option value="">"No site"</option>{site_options}</select></label>
                </div>
                <label>"Tags, separated by commas"<input type="text" name="tags" maxlength="900" value=d.row.tags.join(", ") placeholder="finance, kiosk"/></label>
                <label>"Notes"<textarea name="notes" rows="3" maxlength="4000">{textarea_text(&d.notes)}</textarea></label>
                <button type="submit">"Save"</button>
            </form>
        }
    });
    view! {
        <section class="device-section">
            <h2>"Manage"</h2>
            {edit}
            {d.desktop_policy.map(|policy| workstation_desktop_policy(ctx, id, policy))}
        </section>
    }
    .into_any()
}

fn workstation_desktop_policy(
    ctx: &PageCtx,
    id: uuid::Uuid,
    policy: DesktopPolicyView,
) -> impl IntoView {
    let locked = policy.source == DesktopPolicySource::Company;
    let enabled = policy.source == DesktopPolicySource::Workstation;
    let effective = if !policy.applied {
        "Waiting for the enrolled agent to confirm this policy and its local opt-in."
    } else if enabled && policy.endpoint_opted_in {
        "Notify with Stop · Administrators may connect without approval. Windows sign-in requires a compatible agent and a signed grant. Locked sessions remain unavailable."
    } else if enabled {
        "Ask first · The workstation has not confirmed local opt-in. A signed-in user must approve each request."
    } else {
        "Ask first · A signed-in user must approve each request."
    };
    let edit = policy.can_edit.then(|| view! {
        <form method="post" action=format!("/devices/{id}/desktop-policy") class="inline-form">
            <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
            <input type="hidden" name="revision" value=policy.revision.to_string()/>
            <label><input type="checkbox" name="policy" value="enabled" aria-describedby="desktop-policy-status" checked=enabled disabled=locked/>" Allow unattended access"</label>
            <button type="submit" disabled=locked>"Save policy"</button>
        </form>
    });
    let local = (enabled && policy.applied && !policy.endpoint_opted_in && policy.can_edit).then(|| view! {
        <p class="muted small">"To opt in, open PowerShell as administrator in this enrollment’s installed agent folder. Replace the placeholder with the exact console URL used for enrollment."</p>
        <pre><code>{r#".\flyw8t-agent.exe --console "<enrolled console URL>" desktop-policy enable"#}</code></pre>
    });
    view! {
        <div id="desktop-policy">
            <h3>"Remote desktop"</h3>
            <p>{policy.source.label()}</p>
            <p class="muted small" id="desktop-policy-status">{effective}</p>
            {edit}
            {locked.then(|| view! {
                <p class="muted small">"Your company requires the person at the workstation to approve every desktop request."</p>
            })}
            {local}
        </div>
    }
}

fn device_agent_update_policy(ctx: &PageCtx, d: &DeviceDetail) -> impl IntoView {
    let policy = d.agent_update_policy;
    let status = if d.row.retired {
        "Device retired"
    } else if policy.allows_automatic_updates() {
        "Enabled by policy"
    } else if !policy.organization_enabled && policy.device_opted_out {
        "Organization paused · Device opted out"
    } else if policy.device_opted_out {
        "Device opted out"
    } else {
        "Paused by organization"
    };
    let edit = (ctx.is_admin && !d.row.retired).then(|| view! {
        <form method="post" action=format!("/devices/{}/agent-update-policy", d.row.id) class="inline-form">
            <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
            <label>"Device preference"<select name="policy">
                <option value="inherit" selected=!policy.device_opted_out>"Follow organization"</option>
                <option value="opt-out" selected=policy.device_opted_out>"Opt out"</option>
            </select></label>
            <button type="submit">"Save preference"</button>
        </form>
    });
    view! {
        <details id="agent-update-policy" class="device-section">
            <summary>"Automatic agent updates · "{status}</summary>
            <p class="hint">"This preference applies when signed automatic updates are available. An organization pause applies to every device."</p>
            {edit}
        </details>
    }
}

/// The device's last report at a glance: disks, memory, uptime and how old the report is.
fn inventory_trend(
    samples: impl Iterator<Item = (OffsetDateTime, u8)>,
    label: &str,
    latest: u8,
) -> impl IntoView {
    let values: Vec<_> = samples.collect();
    if values.len() < 2 {
        return view! { <meter min="0" max="100" low="75" high="90" optimum="0" value=latest.to_string() aria-label=label.to_string()></meter> }.into_any();
    }
    let last = values.len() - 1;
    let points = values
        .iter()
        .enumerate()
        .map(|(i, (_, pct))| format!("{},{}", i * 160 / last, 100 - (*pct).min(100)))
        .collect::<Vec<_>>()
        .join(" ");
    let area = format!("0,100 {points} 160,100");
    let end = 100 - values[last].1.min(100);
    let readings = values
        .into_iter()
        .map(|(time, pct)| {
            view! { <li>{format!("{} · {pct}% used", fmt::timestamp(time))}</li> }
        })
        .collect_view();
    view! {
        <details class="metric-history">
            <summary aria-label=format!("Show {label} history")>
                <svg viewBox="0 0 164 104" preserveAspectRatio="none" aria-hidden="true">
                    <g transform="translate(2 2)">
                        <polygon points=area fill="currentColor" opacity=".13"></polygon>
                        <polyline points=points stroke="currentColor" fill="none" stroke-width="2" vector-effect="non-scaling-stroke"></polyline>
                        <line x1="160" x2="160" y1=end.to_string() y2=end.to_string()
                            stroke="currentColor" stroke-width="6" stroke-linecap="round" vector-effect="non-scaling-stroke"></line>
                    </g>
                </svg>
            </summary>
            <ol class="inventory-trend" aria-label=format!("{label}, readings from oldest to newest")>{readings}</ol>
        </details>
    }.into_any()
}

fn glance_section(
    ctx: &PageCtx,
    d: &DeviceDetail,
    history: &[InventorySample],
    refreshing: bool,
) -> impl IntoView {
    let refresh = (ctx.can_run && !d.row.retired).then(|| view! {
        <form method="post" action=format!("/devices/{}/jobs", d.row.id)>
            <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
            <input type="hidden" name="action" value="system.info"/>
            <input type="hidden" name="return_to_device" value="yes"/>
            <button type="submit" class="device-button device-refresh" disabled=refreshing>{icon("RefreshCw")}{if refreshing { "Refresh pending" } else { "Refresh data" }}</button>
        </form>
    });
    let Some(inv) = d.inventory.as_ref() else {
        return view! {
            <section class="device-snapshot">
                <header><h2>"Performance"</h2><div><p class="muted small">"Awaiting first report"</p>{refresh}</div></header>
            </section>
        }.into_any();
    };
    let now = ctx.now;
    let r = &inv.report;
    let memory = (r.hardware.memory_total_bytes > 0).then(|| {
        let pct = used_percent(
            r.hardware.memory_total_bytes,
            r.hardware.memory_available_bytes,
        );
        let trend = inventory_trend(history.iter().filter_map(|s| s.memory_used.map(|pct| (s.received_at, pct))), "Memory used", pct);
        view! {
            <div class="stat device-metric device-memory">
                <span class="k">{icon("MemoryStick")}"Memory"</span>
                <span class="v">{format!("{pct}%")}</span>
                <span class="muted small">{format!("{} free of {}", fmt::bytes(r.hardware.memory_available_bytes), fmt::bytes(r.hardware.memory_total_bytes))}</span>
                {trend}
            </div>
        }
    });
    let disks = r
        .disks
        .iter()
        .filter(|k| !k.removable && k.total_bytes > 0)
        .map(|k| {
            let pct = used_percent(k.total_bytes, k.available_bytes);
            let aria = format!("Disk {} used", k.mount_point);
            let trend = inventory_trend(history.iter().filter_map(|s| {
                s.disk_used.iter().find(|(mount, _)| mount == &k.mount_point).map(|(_, pct)| (s.received_at, *pct))
            }), &aria, pct);
            view! {
                <div class="stat device-metric device-disk">
                    <span class="k">{icon("HardDrive")}{format!("Disk {}", k.mount_point)}</span>
                    <span class="v">{format!("{pct}%")}</span>
                    <span class="muted small">{format!("{} free of {}", fmt::bytes(k.available_bytes), fmt::bytes(k.total_bytes))}</span>
                    {trend}
                </div>
            }
        })
        .collect_view();
    view! {
        <section class="device-snapshot" aria-label="Device monitoring">
            <header>
                <h2>"Performance"</h2>
                <div><p class="muted small" title=format!("Collected {}", fmt::timestamp(r.collected_at))>{icon("Clock3")}"Last reported "{time_cell(now, inv.received_at)}</p>{refresh}</div>
            </header>
            <div class="stats">
                {memory}
                {disks}
                <div class="stat device-metric device-uptime"><span class="k">{icon("Clock3")}"Uptime"</span><span class="v">{fmt::duration_secs(r.uptime_secs)}</span><span class="muted small">"At time of report"</span></div>
            </div>
        </section>
    }.into_any()
}

pub fn bulk_confirm_page(ctx: &PageCtx, c: BulkConfirm) -> String {
    let now = ctx.now;
    let count = c.devices.len();
    let mut hidden: Vec<(&'static str, String)> = c
        .devices
        .iter()
        .map(|d| ("device", d.id.to_string()))
        .collect();
    hidden.push(("count", count.to_string()));
    hidden.push(("confirm", "yes".into()));
    let rows = c
        .devices
        .iter()
        .map(|d| {
            let href = format!("/devices/{}", d.id);
            let retired = d
                .retired
                .then(|| view! { " " <span class="badge neutral">"retired"</span> });
            view! {
                <tr>
                    <td data-label="Device"><a href=href>{d.name().to_string()}</a>{retired}</td>
                    <td data-label="Organization">{d.organization.name.clone()}</td>
                    <td data-label="Connection">{connection_badge(&d.connection, now)}</td>
                </tr>
            }
        })
        .collect_view();
    let (title, lead, action) = if c.op == "run" {
        let skipped = c.devices.iter().filter(|d| d.retired).count();
        let lead = if skipped > 0 {
            format!("Choose a diagnostic to run on these {count} devices. {skipped} retired device(s) will be skipped.")
        } else {
            format!("Choose a diagnostic to run on these {count} devices. Each gets its own job; the results are grouped as one batch.")
        };
        (
            format!("Run on {count} devices"),
            lead,
            view! { <div class="actions">{action_forms(ctx, "/devices/bulk/run".into(), hidden, "Run on all")}</div> }.into_any(),
        )
    } else {
        let fields = hidden
            .iter()
            .map(|(k, v)| view! { <input type="hidden" name=*k value=v.clone()/> })
            .collect_view();
        (
            format!("Retire {count} devices"),
            "Retiring revokes each device's credential, closes its connection and hides it from the active list. History stays. Jobs not yet delivered expire; a job already running ends with an unknown outcome. This cannot be undone: a retired device must be enrolled again.".to_string(),
            view! {
                <form method="post" action="/devices/bulk/retire" class="danger">
                    <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                    {fields}
                    <button type="submit" class="bad">{format!("Retire all {count}")}</button>
                </form>
            }
            .into_any(),
        )
    };
    let body = view! {
        <p class="crumbs"><a href="/devices">"Devices"</a>" / "</p>
        <h1>{title.clone()}</h1>
        <p class="lead">{lead}</p>
        {action}
        <section>
            <h2>"Devices"</h2>
            <table class="list">
                <thead><tr><th scope="col">"Device"</th><th scope="col">"Organization"</th><th scope="col">"Connection"</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </section>
    };
    shell(&title, ctx, Nav::Devices, None, body)
}

const RELEASE_DOWNLOADS: &str = concat!(
    "https://github.com/spilloid/flyw8t/releases/download/v",
    env!("CARGO_PKG_VERSION"),
    "/",
);

fn windows_downloads(component: &str, label: &'static str) -> impl IntoView {
    let version = env!("CARGO_PKG_VERSION");
    let url =
        format!("{RELEASE_DOWNLOADS}flyw8t-{component}-v{version}-x86_64-pc-windows-msvc.exe");
    view! {
        <p class="release-downloads">
            <a href=url target="_blank" rel="noopener noreferrer">{label}</a>
            <a href=format!("{RELEASE_DOWNLOADS}SHA256SUMS") target="_blank" rel="noopener noreferrer">"SHA256SUMS"</a>
        </p>
    }
}

fn desktop_launch_section(ctx: &PageCtx, d: &DeviceDetail) -> Option<impl IntoView> {
    if !ctx.can_support || d.row.retired || !d.os_family.eq_ignore_ascii_case("windows") {
        return None;
    }
    let host = flyw8t_protocol::desktop_link::host(&d.row.hostname);
    let query = host.map(|h| format!("?host={h}")).unwrap_or_default();
    let target = match host {
        Some(h) => format!("Confirm {h} in Technician before connecting."),
        None => "Enter the computer name or IP address in Technician.".into(),
    };
    let device = d.row.id;
    Some(view! {
        <details class="device-overflow">
            <summary class="device-button" aria-label="More device actions">{icon("Ellipsis")}</summary>
            <div class="desktop-link-help"><div class="device-overflow-menu">
            {ctx.can_control.then(|| view! {
                <p class="muted small" id="rdp-hint">"RDP signs in to Windows and may lock the local screen."</p>
                <form method="post" action=format!("/devices/{device}/rdp")>
                    <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                    <button type="submit" class="device-button" aria-describedby="rdp-hint">"Browser RDP"</button>
                </form>
                {ctx.is_admin.then(|| view! { <p><a href=format!("/devices/{device}/rdp/settings")>"Configure browser RDP"</a></p> })}
            })}
            <p><a href=format!("/devices/{device}/join")>"Join Session (attended support)"</a></p>
            <p class="muted small">{target}" Direct connections require a LAN or VPN route."</p>
            <ul>
                <li><a href=format!("flyw8t://open/console{query}")>"Open physical desktop in Technician"</a></li>
                <li><p class="muted small">"RDP opens Technician and may lock the local screen."</p>
                    <a href=format!("flyw8t://open/sign-in{query}")>"Sign in with RDP"</a></li>
                <li><a href=format!("flyw8t://open/assist{query}")>"Help a Windows session through Technician"</a></li>
                <li><a href=format!("flyw8t://open/terminal{query}")>"Open direct SSH"</a>" · Requires SSH on the device."</li>
            </ul>
            {windows_downloads("technician", "Download Flyw8t Technician (Windows x64)")}
            <p class="muted small">"Check the executable against SHA256SUMS and verify the publisher signature. Open Technician and choose Browser links → Enable for this Windows user."</p>
            </div></div>
        </details>
    })
}

pub fn browser_rdp_unavailable(
    ctx: &PageCtx,
    device: uuid::Uuid,
    name: &str,
    gateway_configured: bool,
) -> String {
    shell(
        "RDP",
        ctx,
        Nav::Devices,
        None,
        view! {
            <p class="crumbs"><a href=format!("/devices/{device}#device-connection-options")>{name.to_owned()}</a></p>
            <h1>"RDP"</h1>
            <p>{if gateway_configured {
                "This device needs a Guacamole connection link. Ask an administrator to link its RDP connection."
            } else {
                "An administrator needs to configure the browser RDP gateway first."
            }}</p>
            {(gateway_configured && ctx.is_admin).then(|| view! {
                <p><a class="button" href=format!("/devices/{device}/rdp/settings")>"Configure browser RDP"</a></p>
            })}
        },
    )
}

pub fn browser_rdp_settings(
    ctx: &PageCtx,
    device: uuid::Uuid,
    name: &str,
    form: Option<(String, Option<String>)>,
) -> String {
    shell(
        "Configure browser RDP",
        ctx,
        Nav::Devices,
        None,
        view! {
            <p class="crumbs"><a href=format!("/devices/{device}#device-connection-options")>{name.to_owned()}</a></p>
            <h1>"Configure browser RDP"</h1>
            {if let Some((gateway, existing)) = form {
                view! {
                    <p>"Open the device’s RDP connection in Guacamole and copy its connection URL."
                        " The gateway still controls who can use it."</p>
                    <form class="card stack" method="post" action=format!("/devices/{device}/rdp/settings")>
                        <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                        <label>"Guacamole connection URL"
                            <input type="url" name="connection" maxlength="768" value=existing.unwrap_or_default()/>
                        </label>
                        <p class="muted small">"Gateway: "{gateway}". Clear the URL and save to remove the link."</p>
                        <button type="submit">"Save connection"</button>
                    </form>
                }.into_any()
            } else {
                view! { <p>"Set "<code>"FLYW8T_GUACAMOLE_URL"</code>" to the gateway’s HTTPS address before linking a connection."</p> }.into_any()
            }}
        },
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PhysicalConsoleCheck {
    Active,
    NoActiveLogin,
    NoConsole,
    Unknown,
    Unsupported,
    Offline,
    Busy,
    TimedOut,
}

pub fn physical_console_result(
    ctx: &PageCtx,
    device_id: uuid::Uuid,
    device_name: &str,
    status: PhysicalConsoleCheck,
) -> String {
    let (finding, detail) = match status {
        PhysicalConsoleCheck::Active => (
            "A user is signed in at the Windows physical console.",
            "Windows can keep a user signed in while the screen is locked. Lock state and input access are unknown.",
        ),
        PhysicalConsoleCheck::NoActiveLogin => (
            "Windows reported no active login at the physical console.",
            "A user signed in through Remote Desktop can be in a separate session.",
        ),
        PhysicalConsoleCheck::NoConsole => (
            "Windows reported no attached physical console.",
            "This can happen briefly while Windows switches sessions.",
        ),
        PhysicalConsoleCheck::Unknown => (
            "Windows could not determine the physical console state.",
            "If the device is switching sessions, give it a moment and check again.",
        ),
        PhysicalConsoleCheck::Unsupported => (
            "This check requires an updated Windows agent.",
            "Upgrade the agent on this device, then run the check again.",
        ),
        PhysicalConsoleCheck::Offline => (
            "This console instance has no live connection to the agent.",
            "Check the device’s connection before trying again.",
        ),
        PhysicalConsoleCheck::Busy => (
            "The agent or console is busy.",
            "Wait a moment, then run the check again.",
        ),
        PhysicalConsoleCheck::TimedOut => (
            "The check timed out waiting for the agent.",
            "Check the device’s connection, then try again.",
        ),
    };
    let device_url = format!("/devices/{device_id}");
    let body = view! {
        <p class="crumbs"><a href="/devices">"Devices"</a>" / "<a href=device_url>{device_name.to_owned()}</a></p>
        <h1>"Physical console check"</h1>
        <section class="card" aria-labelledby="console-finding">
            <h2 id="console-finding">{finding}</h2>
            <p>{detail}</p>
            <p class="muted small">"Result at "<time datetime=fmt::iso(ctx.now)>{fmt::timestamp(ctx.now)}</time></p>
        </section>
    };
    shell("Physical console check", ctx, Nav::Devices, None, body)
}

#[derive(Clone, Copy)]
pub enum BackgroundTerminalPolicyCheck {
    Enabled,
    Disabled,
    Unavailable,
    Unsupported,
    Offline,
    Busy,
    TimedOut,
    Expired,
}

pub enum BackgroundTerminalStep {
    Policy(Option<String>),
    LivePolicy {
        admission: String,
        signed_in_available: bool,
    },
    Confirmation,
}

fn windows_execution_account_label(account: WindowsExecutionAccount) -> &'static str {
    match account {
        WindowsExecutionAccount::LocalSystem => "LocalSystem (NT AUTHORITY\\SYSTEM)",
        WindowsExecutionAccount::LocalService => "Local Service",
        WindowsExecutionAccount::NetworkService => "Network Service",
        WindowsExecutionAccount::OtherWindowsAccount => "Other Windows account",
    }
}

pub fn background_terminal_policy_result(
    ctx: &PageCtx,
    device: uuid::Uuid,
    device_name: &str,
    result: BackgroundTerminalPolicyCheck,
    step: BackgroundTerminalStep,
    agent_account: Option<WindowsExecutionAccount>,
) -> String {
    use BackgroundTerminalPolicyCheck::*;

    let title = match &step {
        BackgroundTerminalStep::Policy(_) | BackgroundTerminalStep::LivePolicy { .. } => {
            "Background terminal policy"
        }
        BackgroundTerminalStep::Confirmation => "Background terminal access",
    };
    let live = matches!(&step, BackgroundTerminalStep::LivePolicy { .. });
    let signed_in_available = matches!(
        &step,
        BackgroundTerminalStep::LivePolicy {
            signed_in_available: true,
            ..
        }
    );
    let finding = match result {
        Enabled if matches!(&step, BackgroundTerminalStep::Confirmation) => {
            "Technician access verified."
        }
        Enabled => "Local policy is enabled.",
        Disabled => "Local policy is disabled.",
        Unavailable => "The agent could not verify local policy.",
        Unsupported => "This agent version does not report local terminal policy.",
        Offline => "The agent disconnected or reconnected during the check.",
        Busy => "The agent or console is busy.",
        TimedOut => "The agent did not answer in time.",
        Expired => "This confirmation expired. Check local policy again.",
    };
    let confirmation = match step {
        BackgroundTerminalStep::Policy(Some(secret))
        | BackgroundTerminalStep::LivePolicy {
            admission: secret, ..
        } => Some(view! {
            <form method="post" action=format!("/devices/{device}/background-terminal/admission") class="inline-form">
                <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                <input type="hidden" name="admission" value=secret/>
                {live.then(|| view! { <input type="hidden" name="start_terminal" value="1"/> })}
                <button type="submit">{if live { "Open background terminal" } else { "Verify session access" }}</button>
                {signed_in_available.then(|| view! {
                    <button type="submit" class="secondary" name="account" value="signed_in_user" aria-describedby="signed-in-terminal-note">
                        "Request signed-in user terminal"
                    </button>
                })}
                <span class="muted small">"This confirmation is valid for 30 seconds in this sign-in session."</span>
            </form>
        }),
        _ => None,
    };
    let body = view! {
        <p class="crumbs">
            <a href="/devices">"Devices"</a>" / "<a href=format!("/devices/{device}")>{device_name.to_owned()}</a>
        </p>
        <h1>{title}</h1>
        <section class="card" aria-labelledby="terminal-policy-finding">
            <h2 id="terminal-policy-finding">{finding}</h2>
            {agent_account.map(|account| view! { <p><strong>"Current agent account: "</strong>{windows_execution_account_label(account)}</p> })}
            {confirmation}
            {signed_in_available.then(|| view! {
                <p class="muted small" id="signed-in-terminal-note">"The person at the device must approve a signed-in user terminal and can end it locally."</p>
            })}
            {(!live).then(|| view! { <p>"Interactive PowerShell sessions are still in development."</p> })}
            <p class="muted small">"Checked at "<time datetime=fmt::iso(ctx.now)>{fmt::timestamp(ctx.now)}</time></p>
        </section>
    };
    shell(title, ctx, Nav::Devices, None, body)
}

pub fn background_terminal_page(
    ctx: &PageCtx,
    device: uuid::Uuid,
    name: &str,
    session_id: uuid::Uuid,
    account: TerminalAccount,
) -> String {
    let ws = format!("/devices/{device}/background-terminal/sessions/{session_id}/ws");
    let signed_in = account == TerminalAccount::SignedInUser;
    let (title, account_label, account_value) = match account {
        TerminalAccount::LocalSystem => (
            "Background terminal",
            windows_execution_account_label(WindowsExecutionAccount::LocalSystem),
            "local_system",
        ),
        TerminalAccount::SignedInUser => (
            "Signed-in user terminal",
            "Signed-in user (attended)",
            "signed_in_user",
        ),
    };
    let consent_wait_ms = signed_in.then(|| {
        (TERMINAL_CONSENT_TIMEOUT + std::time::Duration::from_secs(10))
            .as_millis()
            .to_string()
    });
    let body = view! {
        <p class="crumbs">
            <a href="/devices">"Devices"</a>" / "<a href=format!("/devices/{device}")>{name.to_owned()}</a>
        </p>
        <h1>{title}</h1>
        <section class="card background-terminal" id="background-terminal" aria-label="PowerShell session"
            data-terminal-ws=ws data-terminal-csrf=ctx.csrf.clone() data-terminal-account=account_value
            data-terminal-consent-wait-ms=consent_wait_ms>
            <div class="terminal-toolbar">
                <div>
                    <h2>"PowerShell"</h2>
                    <p class="muted small">{account_label}</p>
                    {signed_in.then(|| view! {
                        <p class="muted small">"To use a different account, end this terminal and open a new one from the device page."</p>
                    })}
                </div>
                <div class="terminal-controls">
                    <button id="background-terminal-interrupt" class="secondary" type="button" disabled=true>"Send Ctrl+C"</button>
                    <button id="background-terminal-end" class="bad" type="button" disabled=true>{if signed_in { "Cancel request" } else { "End session" }}</button>
                </div>
            </div>
            <div class="terminal-notices">
                <p id="background-terminal-status" class="badge neutral" role="status">{if signed_in { "Requesting local approval" } else { "Connecting" }}</p>
                <p id="background-terminal-detail" class="muted small">{signed_in.then_some("The person at the device must approve before you can type.")}</p>
                <p id="background-terminal-warning" class="small" role="alert" hidden=true></p>
            </div>
            <div class="terminal-viewport" role="region" aria-label="Terminal screen">
                <div id="background-terminal-screen"></div>
            </div>
            <noscript><p class="flash bad">"PowerShell sessions need JavaScript in this browser."</p></noscript>
        </section>
    };
    shell_with(
        title,
        ctx,
        Nav::Devices,
        None,
        Some("/static/terminal.js"),
        body,
    )
}

#[cfg(feature = "desktop-pilot")]
pub fn desktop_pilot_visible(ctx: &PageCtx, device: &DeviceDetail) -> bool {
    ctx.can_support && !device.row.retired && device.os_family.eq_ignore_ascii_case("windows")
}

#[cfg(feature = "desktop-pilot")]
fn desktop_pilot_section(ctx: &PageCtx, device: uuid::Uuid, allow_escape: bool) -> impl IntoView {
    view! {
        <section class="device-section" id="desktop-pilot" aria-labelledby="desktop-pilot-title"
            data-endpoint=format!("/api/devices/{device}/desktop-pilot") data-csrf=ctx.csrf.clone()>
            <h2 id="desktop-pilot-title">"Live Windows sign-in preview (lab only)"</h2>
            <p class="muted small">
                {if allow_escape {
                    "Single-use local approval for this preview includes one Escape gesture on the signed-out lab VM."
                } else {
                    "This view-only preview of the signed-out lab VM requires single-use local approval."
                }}
                " The final frame clears after 10 seconds."
            </p>
            <div class="device-action-group">
                <button id="desktop-pilot-open" type="button" aria-controls="desktop-pilot-frame" disabled=true>"Open live lab preview"</button>
                {allow_escape.then(|| view! {
                    <button id="desktop-pilot-escape" class="secondary" type="button" disabled=true hidden=true>"Send Escape once"</button>
                })}
                <button id="desktop-pilot-close" class="secondary" type="button" aria-controls="desktop-pilot-frame" hidden=true>"Close"</button>
            </div>
            <p id="desktop-pilot-status" class="muted small" role="status"></p>
            <canvas id="desktop-pilot-frame" data-frames="0" data-escaped="false" width="0" height="0"
                role="img" aria-label="Windows lab sign-in preview" hidden=true></canvas>
            <noscript><p class="muted small">"The lab preview needs JavaScript."</p></noscript>
        </section>
    }
}

pub fn device_page(
    ctx: &PageCtx,
    d: DeviceDetail,
    history: &[InventorySample],
    refreshing: bool,
) -> String {
    device_page_with_desktop_status(ctx, d, history, refreshing, None)
}

pub fn device_page_with_desktop_status(
    ctx: &PageCtx,
    d: DeviceDetail,
    history: &[InventorySample],
    refreshing: bool,
    unavailable: Option<&str>,
) -> String {
    render_device_page(ctx, d, history, refreshing, DesktopLab::None, unavailable)
}

enum DesktopLab {
    None,
    #[cfg(feature = "desktop-pilot")]
    Pilot {
        allow_escape: bool,
    },
    #[cfg(feature = "desktop-pilot")]
    Alpha {
        allow_control: bool,
    },
}

#[cfg(feature = "desktop-pilot")]
pub fn device_page_with_desktop_pilot(
    ctx: &PageCtx,
    d: DeviceDetail,
    history: &[InventorySample],
    refreshing: bool,
    allow_escape: bool,
) -> String {
    render_device_page(
        ctx,
        d,
        history,
        refreshing,
        DesktopLab::Pilot { allow_escape },
        None,
    )
}

#[cfg(feature = "desktop-pilot")]
pub fn device_page_with_desktop_alpha(
    ctx: &PageCtx,
    d: DeviceDetail,
    history: &[InventorySample],
    refreshing: bool,
    allow_control: bool,
) -> String {
    render_device_page(
        ctx,
        d,
        history,
        refreshing,
        DesktopLab::Alpha { allow_control },
        None,
    )
}

fn desktop_alpha_section(
    ctx: &PageCtx,
    device: uuid::Uuid,
    available: bool,
    allow_control: bool,
    unattended: bool,
    sign_in: bool,
    refresh_pending: bool,
) -> impl IntoView {
    view! {
        <section class="device-section desktop-alpha" id="desktop-alpha" aria-labelledby="desktop-alpha-title" hidden=true
            data-endpoint=format!("/api/devices/{device}/desktop") data-csrf=ctx.csrf.clone()
            data-device=device.to_string() data-available=available.to_string()
            data-unattended=unattended.to_string() data-sign-in=sign_in.to_string()
            data-can-control=allow_control.to_string() data-refresh-pending=refresh_pending.to_string()
            data-state="idle" data-control="false">
            <div class="desktop-alpha-header">
                <h2 id="desktop-alpha-title">"Windows desktop"</h2>
                <p id="desktop-alpha-status" role="status"></p>
            </div>
            <form id="desktop-alpha-target-form" class="inline-form" hidden=true>
                <label>"Windows session"<select id="desktop-alpha-target" required=true></select></label>
                <button class="device-button" type="submit">"Continue"</button>
            </form>
            <div class="desktop-alpha-actions">
                <button id="desktop-alpha-reconnect" class="device-button" type="button" hidden=true
                    aria-controls="desktop-alpha-frame">"Reconnect"</button>
                <button id="desktop-alpha-reauthenticate" class="device-button" type="button" hidden=true
                    aria-controls="desktop-alpha-frame">"Reauthenticate"</button>
                <button id="desktop-alpha-close" class="device-button" type="button" hidden=true
                    aria-controls="desktop-alpha-frame">"Close session"</button>
            </div>
            <p class="muted small" id="desktop-alpha-stats" hidden=true></p>
            <p id="desktop-alpha-input-hint" class="muted small" hidden=true>
                "Focus the desktop to send input. Press Ctrl+Shift+Enter to release input and focus Close session."
            </p>
            <canvas id="desktop-alpha-frame" width="0" height="0" tabindex="-1" data-frames="0"
                role="img" aria-label="Remote Windows desktop" hidden=true></canvas>
        </section>
    }
}

fn render_device_page(
    ctx: &PageCtx,
    d: DeviceDetail,
    history: &[InventorySample],
    refreshing: bool,
    _desktop_lab: DesktopLab,
    desktop_unavailable: Option<&str>,
) -> String {
    let now = ctx.now;
    let connected = matches!(d.row.connection, Connection::Connected { .. });
    let live_since = match &d.row.connection {
        Connection::Connected { since } => fmt::iso(*since),
        _ => String::new(),
    };
    let conn_detail = match &d.row.connection {
        Connection::Connected { since } => format!(
            "Live authenticated connection since {} ({}).",
            fmt::timestamp(*since),
            fmt::ago(now, *since)
        ),
        Connection::Disconnected { last_seen: Some(t) } => format!(
            "Not connected. Last authenticated message {} ({}).",
            fmt::timestamp(*t),
            fmt::ago(now, *t)
        ),
        _ => "Enrolled but has never connected.".into(),
    };
    let credential = match d.credential.clone() {
        Some(c) if c.revoked_at.is_some() => format!(
            "Credential {} revoked {}.",
            c.fingerprint,
            fmt::timestamp(c.revoked_at.unwrap())
        ),
        Some(c) => format!(
            "Ed25519 key {} registered {}.",
            c.fingerprint,
            fmt::timestamp(c.created_at)
        ),
        None => "No credential on record.".into(),
    };
    let revoke = (ctx.can_retire && !d.row.retired && d.credential.as_ref().is_some_and(|c| c.revoked_at.is_none())).then(|| {
        let url = format!("/devices/{}/revoke", d.row.id);
        view! {
            <form method="post" action=url class="danger">
                <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                <label class="inline"><input type="checkbox" name="confirm" value="yes" required=true/>" I understand this disconnects the device permanently; it must be re-enrolled."</label>
                <button type="submit" class="bad">"Revoke device credential"</button>
            </form>
        }
    });
    let retire = (ctx.can_retire && !d.row.retired).then(|| {
        view! {
            <form method="post" action=format!("/devices/{}/retire", d.row.id) class="danger">
                <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                <label class="inline"><input type="checkbox" name="confirm" value="yes" required=true/>" Retire this device: revoke its credential, close its connection and hide it from the active list. Its history stays with this organization. Jobs not yet delivered expire; a job already running ends with an unknown outcome. To manage it again, or under another organization, enroll it again."</label>
                <button type="submit" class="bad">"Retire device"</button>
            </form>
        }
    });
    // Both end the device's access for good, so they sit together, closed until asked for.
    let danger = (revoke.is_some() || retire.is_some()).then(|| {
        view! {
            <details class="card dangerzone">
                <summary>"Revoke or retire this device"</summary>
                {revoke}
                {retire}
            </details>
        }
    });
    let glance = glance_section(ctx, &d, history, refreshing);
    let title = d.row.name().to_string();
    let manage = manage_section(ctx, &d);
    let direct_tools = desktop_launch_section(ctx, &d);
    let windows = d.os_family.eq_ignore_ascii_case("windows");
    let enrolled_desktop = ctx.can_support && windows && !d.row.retired;
    #[cfg(feature = "desktop-pilot")]
    let (enrolled_desktop, alpha_control, desktop_pilot) = match _desktop_lab {
        DesktopLab::Alpha { allow_control } => (enrolled_desktop, allow_control, None),
        DesktopLab::Pilot { allow_escape } if desktop_pilot_visible(ctx, &d) => (
            false,
            false,
            Some(desktop_pilot_section(ctx, d.row.id, allow_escape)),
        ),
        _ => (enrolled_desktop, true, None),
    };
    #[cfg(not(feature = "desktop-pilot"))]
    let (alpha_control, desktop_pilot) = (true, None::<()>);
    let desktop_control = ctx.can_control && alpha_control;
    let desktop_available = connected && desktop_unavailable.is_none();
    let script = if enrolled_desktop {
        Some("/static/desktop-alpha.js")
    } else {
        desktop_pilot.as_ref().map(|_| "/static/desktop-pilot.js")
    };
    let policy_pending = connected && d.desktop_policy.is_some_and(|policy| !policy.applied);
    let desktop_policy = d.desktop_policy.map_or_else(
        || "Desktop policy has not been confirmed by the agent.".to_string(),
        |policy| {
            let status = if policy.applied {
                "Applied by the agent."
            } else {
                "Awaiting agent confirmation."
            };
            if policy.source == DesktopPolicySource::Workstation && !policy.applied {
                "Unattended access requested · Awaiting agent confirmation.".to_owned()
            } else if policy.source == DesktopPolicySource::Workstation && !policy.endpoint_opted_in {
                format!("Ask first · Local opt-in is unconfirmed. {status}")
            } else if policy.source == DesktopPolicySource::Workstation && !ctx.is_admin {
                format!("Ask first · This workstation allows unattended access for administrators. {status}")
            } else {
                format!(
                    "{} · {}. {status}",
                    policy.source.mode_label(),
                    policy.source.label()
                )
            }
        },
    );
    let sign_in = desktop_available && d.desktop_policy.is_some_and(|policy| policy.sign_in_target);
    let desktop_availability = if !connected {
        "Windows desktop is unavailable while this device is offline.".to_owned()
    } else if let Some(reason) = desktop_unavailable {
        reason.to_owned()
    } else if sign_in {
        "Windows is signed out. The relay can read keystrokes. Do not enter a Windows password or PIN. A session change requires a new request.".to_owned()
    } else if !ctx.can_control {
        "View only is available. Control permission is required to request control.".to_owned()
    } else if !alpha_control {
        "View only is available. This provider does not allow control.".to_owned()
    } else {
        "Online. The Windows session is checked when you connect.".to_owned()
    };
    let run_scripts = ctx.can_run_scripts && windows && !d.row.retired;
    let terminal = (ctx.can_support || ctx.can_control) && windows && !d.row.retired;
    let terminal_note = if !ctx.can_control {
        Some("Control permission is required to open a terminal.")
    } else if !connected {
        Some("The device is offline. The agent must be connected to check background terminal policy.")
    } else {
        None
    };
    let console_check = (ctx.can_support && connected && !d.row.retired && windows).then(|| {
        view! {
            <section class="device-section device-console-check" aria-labelledby="console-check-title">
                <h2 id="console-check-title">"Physical console"</h2>
                <p class="muted small">"Ask the agent whether a user is signed in at this PC’s physical desktop."</p>
                <form method="post" action=format!("/devices/{}/physical-console/check", d.row.id)>
                    <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                    <button type="submit">"Check physical console"</button>
                </form>
            </section>
        }
    });
    let tags = tag_chips(&d.row.tags);
    let hostname =
        (title != d.row.hostname).then(|| view! { <span>{d.row.hostname.clone()}</span> });
    let notes = (!d.notes.is_empty())
        .then(|| view! { <dt>"Notes"</dt><dd class="notes">{d.notes.clone()}</dd> });
    let retired_note = d.row.retired.then(|| view! { <p class="flash bad">"This device is retired. Its credential is revoked; it cannot connect or run jobs."</p> });
    let org_line = format!(
        "{}{}",
        d.row.organization.name,
        d.row
            .site
            .clone()
            .map(|s| format!(" / {s}"))
            .unwrap_or_default()
    );
    let os = d.row.os.clone().unwrap_or_else(|| d.os_family.clone());
    let address = d.inventory.as_ref().and_then(|inventory| {
        inventory
            .report
            .network
            .iter()
            .flat_map(|nic| &nic.addresses)
            .find_map(|address| {
                let address = address.split('/').next()?;
                let ip = address.parse::<std::net::IpAddr>().ok()?;
                (!ip.is_unspecified() && !ip.is_loopback()).then(|| address.to_owned())
            })
    });
    let activity_url = format!("/devices/{}/activity", d.row.id);
    let show_events = ctx.can_view_device_activity && !d.recent_activity.is_empty();
    let recent = if show_events {
        d.recent_activity.iter().take(5).map(|event| {
            let (glyph, href) = match (event.job, event.support_session) {
                (Some(job), _) => ("FileClock", format!("/jobs/{job}")),
                (_, Some(session)) => ("LifeBuoy", format!("/support/{session}")),
                _ if event.native_desktop.is_some() => ("Monitor", activity_url.clone()),
                _ => ("Activity", activity_url.clone()),
            };
            view! {
                <li class="device-event">
                    <span class="device-event-icon" aria-hidden="true">{icon(glyph)}</span>
                    <div>
                        <a href=href>{event.action.clone()}</a>
                        <p class="muted small">{event.actor.clone()}{event.job_action.clone().map(|job| format!(" · {job}"))}</p>
                    </div>
                    <span class="muted small">{time_cell(now, event.at)}</span>
                </li>
            }
        }).collect_view().into_any()
    } else {
        d.recent_jobs.iter().take(5).map(|job| {
        let result = outcome(job.state, job.verification);
        view! {
            <li class="device-event">
                <span class="device-event-icon" aria-hidden="true">{icon(match job.action.as_str() {
                    "script.run" => "FileCode2", "system.info" => "RefreshCw", _ => "Activity"
                })}</span>
                <div>
                    <a href=format!("/jobs/{}", job.id)>{match job.action.as_str() {
                        "script.run" => "Script run".to_owned(), "system.info" => "Inventory refresh".to_owned(), _ => job.action.clone()
                    }}</a>
                    " "{badge(result.tone, result.label)}
                    <p class="muted small">{job.requested_by.clone()}{(!job.params.is_empty()).then(|| format!(" · {}", job.params))}</p>
                </div>
                <span class="muted small">{time_cell(now, job.created_at)}</span>
            </li>
        }
    }).collect_view().into_any()
    };
    let recent_href = if show_events {
        activity_url.clone()
    } else {
        "#device-jobs".into()
    };
    let body = view! {
        <div class="device-workspace device-console">
            <header class="device-header" id="device-connection-options">
                <div class="scenery device-scenery" aria-hidden="true"><div></div></div>
                <div class="device-heading">
                    <h1>{title.clone()}</h1>
                    <span data-device-presence=live_since role="status" aria-atomic="true">
                        {connection_badge(&d.row.connection, now)}
                    </span>
                    <a class="device-refresh" href=format!("/devices/{}", d.row.id) hidden=true>"Refresh actions"</a>
                    <button type="button" class="device-button device-favorite" aria-label="Add to favorites" aria-pressed="false"
                        data-favorite-device=d.row.id.to_string() data-favorite-org=d.row.organization.id.to_string()>
                        {icon("Star")}
                    </button>
                </div>
                <div class="device-location">
                    <span>{icon("Building2")}{org_line.clone()}</span>
                    <span>{icon("Monitor")}{os}</span>
                    {hostname}
                    {address.map(|address| view! {
                        <span>{icon("Network")}{address.clone()}
                            <button type="button" class="device-button device-copy" aria-label="Copy IP address" data-device-copy=address>{icon("Copy")}</button>
                        </span>
                    })}
                    {tags}
                    <span class="device-copy-message" role="status"></span>
                </div>
                <div class="device-action-group">
                    {enrolled_desktop.then(|| view! {
                        <button id="desktop-alpha-control" class="device-button device-primary" type="button" disabled=true
                            aria-controls="desktop-alpha" aria-describedby="desktop-availability desktop-header-policy">{icon("MousePointer2")}"Request control"</button>
                        <button id="desktop-alpha-view" class="device-button" type="button" disabled=true
                            aria-controls="desktop-alpha" aria-describedby="desktop-availability desktop-header-policy">{icon("Eye")}"View only"</button>
                    })}
                    {terminal.then(|| view! {
                        <form method="post" action=format!("/devices/{}/background-terminal/check", d.row.id)>
                            <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                            <button type="submit" class="device-button" disabled=terminal_note.is_some() title=terminal_note
                                data-console-action="terminal" aria-describedby=terminal_note.map(|_| "background-terminal-hint")>{icon("SquareTerminal")}"Terminal"</button>
                        </form>
                    })}
                    {run_scripts.then(|| view! {
                        <a class="device-button" data-console-action="script" href=format!("/devices/{}/scripts", d.row.id)>{icon("FileCode2")}"Run script"</a>
                    })}
                    {direct_tools}
                    {(!windows && ctx.can_support && !d.row.retired).then(|| view! {
                        <a class="device-button" href=format!("/devices/{}/join", d.row.id)>"Join Session"</a>
                    })}
                </div>
                {enrolled_desktop.then(|| view! {
                    <p class="muted small desktop-header-note device-access-policy" id="desktop-header-policy" data-policy-pending=policy_pending.to_string()>{icon("ShieldCheck")}{desktop_policy}</p>
                    <p class="muted small desktop-header-note" id="desktop-availability">{desktop_availability}</p>
                    <noscript><p class="muted small">"The desktop viewer needs JavaScript."</p></noscript>
                })}
                {terminal_note.filter(|_| terminal).map(|note| view! {
                    <p class="muted small" class:sr=!connected id="background-terminal-hint">{note}</p>
                })}
                {retired_note}
            </header>
            <div class="device-content">
                <nav class="device-tabs" aria-label="Device sections">
                    <a data-device-tab="" href="#device-overview">"Overview"</a>
                    <a data-device-tab="" href="#device-reference">"Inventory"</a>
                    <a data-device-tab="" href="#device-jobs">"Jobs"</a>
                    {run_scripts.then(|| view! { <a href=format!("/devices/{}/schedules", d.row.id)>"Schedules"</a> })}
                    {ctx.can_view_device_activity.then(|| view! { <a href=format!("/devices/{}/activity", d.row.id)>"Activity"</a> })}
                    <a data-device-tab="" href="#device-management">"Manage"</a>
                </nav>
                {enrolled_desktop.then(|| desktop_alpha_section(
                    ctx, d.row.id, desktop_available, desktop_control,
                    d.desktop_policy.is_some_and(|p| p.applied && p.endpoint_opted_in && ctx.is_admin
                        && p.source == DesktopPolicySource::Workstation), sign_in, refreshing && connected,
                ))}
                {desktop_pilot}
                <div id="device-overview" data-device-panel="">
                    {glance}
                    <div class="device-columns">
                        <section class="device-panel">
                            <header class="device-panel-heading">
                                <h2>"Recent activity"</h2>
                                <a href=recent_href>"View all"</a>
                            </header>
                            {(!show_events && d.recent_jobs.is_empty()).then(|| view! { <p class="empty">"No jobs yet."</p> })}
                            <ul class="device-feed">{recent}</ul>
                        </section>
                        <section class="device-panel">
                            <header class="device-panel-heading">
                                <h2>"Device details"</h2>
                                <a data-device-tab="" href="#device-reference">"View inventory"</a>
                            </header>
                            <dl class="facts">
                                <dt>"Hostname"</dt><dd>{d.row.hostname.clone()}</dd>
                                <dt>"Organization"</dt><dd>{org_line}</dd>
                                <dt>"Agent connection"</dt><dd data-device-connection="">{conn_detail}</dd>
                                <dt>"Agent version"</dt><dd>{d.row.agent_version.clone().unwrap_or_else(|| "—".into())}</dd>
                                <dt>"Enrolled"</dt><dd>{fmt::timestamp(d.enrolled_at)}</dd>
                                <dt>"External remote access"</dt><dd>{d.remote_access.clone()}</dd>
                            </dl>
                        </section>
                    </div>
                </div>
                <section id="device-jobs" data-device-panel="" class="device-panel">
                    <header class="device-panel-heading"><h2>"Job history"</h2>{ctx.can_view_device_activity.then(|| view! { <a href=activity_url>"View device activity"</a> })}</header>
                    {job_table(d.recent_jobs.clone(), now, false)}
                </section>
                <div id="device-reference" data-device-panel="" class="device-panel">
                    {inventory_section(d.inventory.clone(), now)}
                </div>
                <div id="device-management" data-device-panel="">
                    {manage}
                    {device_agent_update_policy(ctx, &d)}
                    {fields_card(ctx, &d.fields, "device", d.row.id)}
                    <section class="device-panel">
                        <h2>"Device identity"</h2>
                        <dl class="facts">
                            <dt>"Device ID"</dt><dd class="mono">{d.row.id.to_string()}</dd>
                            <dt>"Credential"</dt><dd>{credential}</dd>
                            {notes}
                        </dl>
                    </section>
                    {(ctx.can_run && !d.row.retired || console_check.is_some()).then(|| view! {
                        <details class="device-panel">
                            <summary>"Troubleshooting tools"</summary>
                            {console_check}
                            {(ctx.can_run && !d.row.retired).then(|| run_forms(ctx, d.row.id, connected, d.row.retired))}
                        </details>
                    })}
                    {danger}
                </div>
            </div>
        </div>
    };
    shell_with(
        &title,
        ctx,
        Nav::Devices,
        (refreshing && connected && !enrolled_desktop).then_some(3),
        script,
        body,
    )
}

pub fn device_activity_page(
    ctx: &PageCtx,
    device: &DeviceRow,
    events: Vec<DeviceActivityEvent>,
    older: Option<String>,
) -> String {
    let title = format!("{} activity", device.name());
    let device_href = format!("/devices/{}", device.id);
    let content = if events.is_empty() {
        view! { <p class="empty">"No activity on this page."</p> }.into_any()
    } else {
        view! {
            <ol class="timeline">
                {events.into_iter().map(|event| {
                    let job = event.job.map(|id| view! {
                        <p class="small"><a href=format!("/jobs/{id}")>{event.job_action.unwrap_or_else(|| "View job".into())}</a></p>
                    });
                    let session = event.support_session.map(|id| view! {
                        <p class="small"><a href=format!("/support/{id}")>"View support session"</a></p>
                    });
                    let desktop = event.native_desktop.map(|activity| {
                        use flyw8t_domain::desktop::PhysicalDesktop;
                        let target = match activity.desktop {
                            PhysicalDesktop::SignIn => "Windows sign-in desktop",
                            PhysicalDesktop::SignedIn => "Signed-in Windows desktop",
                        };
                        view! { <p class="small muted">{target}" · Session reference "{activity.attempt_id.to_string()}</p> }
                    });
                    view! {
                        <li>
                            <time datetime=fmt::iso(event.at)>{fmt::timestamp(event.at)}</time>
                            <p><strong>{event.action}</strong>" · "{event.actor}</p>
                            {event.version_report.map(|report| view! { <p class="small muted">{report}</p> })}
                            {job}
                            {session}
                            {desktop}
                        </li>
                    }
                }).collect_view()}
            </ol>
        }.into_any()
    };
    let body = view! {
        <p class="crumbs"><a href="/devices">"Devices"</a>" / "<a href=device_href.clone()>{device.name().to_owned()}</a></p>
        <h1>"Device activity"</h1>
        <p class="muted">"Linked screen shares record actual connections and end times here. Windows Technician session evidence is still in development."</p>
        <section class="card">
            {content}
            {older.map(|cursor| view! {
                <p><a href=format!("{device_href}/activity?before={}", query_value(&cursor))>"Older activity →"</a></p>
            })}
        </section>
    };
    shell(&title, ctx, Nav::Devices, None, body)
}

/// What the jobs list is narrowed to, and which page of it this is.
#[derive(Debug, Clone, Default)]
pub struct JobsView {
    pub state: Option<ExecState>,
    /// A catalog action's name, or empty.
    pub action: String,
    pub batch: Option<BatchSummary>,
    /// From 1.
    pub page: u32,
    /// Older jobs exist beyond this page.
    pub more: bool,
}

/// Jobs to a page.
pub const JOBS_PAGE_SIZE: i64 = 100;

fn jobs_href(v: &JobsView, page: u32) -> String {
    let mut parts = vec![format!("page={page}")];
    if let Some(s) = v.state {
        parts.push(format!("state={}", s.as_str()));
    }
    if !v.action.is_empty() {
        parts.push(format!("action={}", query_value(&v.action)));
    }
    if let Some(b) = &v.batch {
        parts.push(format!("batch={}", b.id));
    }
    format!("/jobs?{}", parts.join("&"))
}

pub fn jobs_page(ctx: &PageCtx, rows: Vec<JobRow>, v: JobsView) -> String {
    let now = ctx.now;
    let state = v.state;
    let previous = (v.page > 1)
        .then(|| view! { <a class="button secondary" href=jobs_href(&v, v.page - 1)>"Newer"</a> });
    let next = v
        .more
        .then(|| view! { <a class="button secondary" href=jobs_href(&v, v.page + 1)>"Older"</a> });
    let paging = (v.page > 1 || v.more).then(|| view! {
        <div class="pagination">{previous}<span class="small muted">{format!("Page {}", v.page)}</span>{next}</div>
    });
    let action_options = flyw8t_protocol::catalog::CATALOG
        .iter()
        .map(|a| view! { <option value=a.name selected={v.action == a.name}>{a.name}</option> })
        .collect_view();
    let batch = v.batch.clone();
    let options = ALL_STATES
        .into_iter()
        .map(|s| {
            let selected = state == Some(s);
            view! { <option value=s.as_str() selected=selected>{s.as_str().replace('_', " ")}</option> }
        })
        .collect_view();
    let refresh = batch.as_ref().filter(|b| b.in_progress > 0).map(|_| 5);
    let title = match &batch {
        Some(b) => format!("Batch {}", fmt::short_id(b.id)),
        None => "Jobs".into(),
    };
    let summary = batch.as_ref().map(|b| {
        view! {
            <p class="crumbs"><a href="/jobs">"Jobs"</a>" / "</p>
            <div class="tiles">
                <div class="tile"><span class="num">{b.total}</span>" jobs"</div>
                <div class="tile"><span class="num">{b.succeeded}</span>" succeeded"</div>
                <div class="tile bad"><span class="num">{b.failed}</span>" failed"</div>
                <div class="tile unknown"><span class="num">{b.unknown}</span>" outcome unknown"</div>
                <div class="tile"><span class="num">{b.in_progress}</span>" in progress"</div>
            </div>
        }
    });
    let batch_field = batch
        .as_ref()
        .map(|b| view! { <input type="hidden" name="batch" value=b.id.to_string()/> });
    let body = view! {
        <h1>{title.clone()}</h1>
        {summary}
        <form method="get" action="/jobs" class="filters">
            {batch_field}
            <select name="state" aria-label="Execution state"><option value="">"Any state"</option>{options}</select>
            <select name="action" aria-label="Action"><option value="">"Any action"</option>{action_options}</select>
            <button type="submit">"Filter"</button>
        </form>
        {job_table(rows, now, true)}
        {paging}
    };
    shell(&title, ctx, Nav::Jobs, refresh, body)
}

fn stream_block(label: &'static str, s: Option<StreamView>) -> impl IntoView {
    s.filter(|s| !s.data.is_empty() || s.truncated).map(|s| {
        let trunc = s.truncated.then(
            || view! { <p class="muted">"Truncated: the device kept the first 256 KiB."</p> },
        );
        view! {
            <h3>{label}</h3>
            {trunc}
            <pre class="output">{s.data}</pre>
        }
    })
}

pub fn job_page(ctx: &PageCtx, j: JobDetail, can_cancel: bool) -> String {
    let now = ctx.now;
    let o = outcome(j.row.state, j.row.verification);
    let in_progress = !j.row.state.is_terminal() && j.row.state != ExecState::OutcomeUnknown;
    let refresh = in_progress.then_some(2);
    let cancel = (can_cancel && in_progress && j.cancel_requested_at.is_none()).then(|| {
        let url = format!("/jobs/{}/cancel", j.row.id);
        let note = if j.row.state.is_pre_dispatch() {
            "Not sent yet: cancelling guarantees it will not run."
        } else {
            "Already sent: the device will be asked to stop. It may finish first; the result will say which."
        };
        view! {
            <form method="post" action=url class="inline-form">
                <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                <button type="submit" class="bad">"Cancel job"</button>
                <span class="muted">{note}</span>
            </form>
        }
    });
    let sign = (j.row.action == "script.run" && j.row.state == ExecState::Created).then(|| {
        let href = format!("/jobs/{}/authorize", j.row.id);
        view! { <p class="card"><strong>"This run waits for a run signature: "</strong><a href=href>"sign and upload it"</a></p> }
    });
    let cancel_note = j.cancel_requested_at.map(|t| {
        view! { <p class="flash bad">{format!("Cancellation requested {}. Waiting for the device to confirm.", fmt::timestamp(t))}</p> }
    });
    let notes = [
        j.state_note.clone(),
        j.verification_note.clone(),
        j.error.clone(),
    ]
    .into_iter()
    .flatten()
    .map(|n| view! { <li>{n}</li> })
    .collect_view();
    let account = if j.row.action == "script.run" {
        j.result.as_ref().and_then(|result| {
            serde_json::from_value::<WindowsExecutionAccount>(
                result.get("windows_account")?.clone(),
            )
            .ok()
        })
    } else {
        None
    };
    let account_only = account.is_some()
        && j.result
            .as_ref()
            .and_then(|r| r.as_object())
            .is_some_and(|r| r.len() == 1);
    let result = j.result.clone().filter(|_| !account_only).map(|r| {
        let pretty = serde_json::to_string_pretty(&r).unwrap_or_default();
        view! { <h3>"Structured result"</h3><pre class="output">{pretty}</pre> }
    });
    let account = account
        .map(windows_execution_account_label)
        .or_else(|| {
            (j.row.action == "script.run" && j.finished_at.is_some() && j.started_at.is_some())
                .then_some("Unavailable")
        })
        .map(|label| view! { <dt>"Windows account reported by agent"</dt><dd>{label}</dd> });
    let exit = j
        .exit_code
        .map(|c| view! { <dt>"Exit code"</dt><dd class="mono">{c}</dd> });
    let events = j
        .events
        .iter()
        .map(|e| {
            let transition = match (&e.from_state, &e.to_state) {
                (Some(f), Some(t)) => format!("{f} → {t}"),
                (None, Some(t)) => format!("→ {t}"),
                _ => String::new(),
            };
            let detail = if e.detail.as_object().is_some_and(|o| o.is_empty()) { String::new() } else { e.detail.to_string() };
            view! {
                <li>
                    <time datetime=fmt::iso(e.at)>{fmt::timestamp(e.at)}</time>
                    " "<strong>{e.kind.clone()}</strong>" "<span class="mono">{transition}</span>
                    " "<span class="muted">{format!("by {}", e.actor)}</span>
                    {(!detail.is_empty()).then(|| view! { <div class="mono small">{detail.clone()}</div> })}
                </li>
            }
        })
        .collect_view();
    let device_href = format!("/devices/{}", j.row.device_id);
    let title = format!("Job {}", fmt::short_id(j.row.id));
    let body = view! {
        <p class="crumbs"><a href="/jobs">"Jobs"</a>" / "</p>
        <h1>{title.clone()}" "{badge(o.tone, o.label)}</h1>
        <p class="lead">{o.explanation}</p>
        {cancel_note}
        {sign}
        {cancel}
        <div class="grid">
            <section class="card">
                <h2>"Request"</h2>
                <dl class="facts">
                    <dt>"Device"</dt><dd><a href=device_href>{j.row.hostname.clone()}</a>{format!(" · {}", j.row.organization.name)}</dd>
                    <dt>"Action"</dt><dd><span class="mono">{j.row.action.clone()}</span>" "<span class="muted">{j.row.params.clone()}</span></dd>
                    <dt>"Requested by"</dt><dd>{format!("{} via {}", j.row.requested_by, j.request_channel)}</dd>
                    <dt>"Created"</dt><dd>{fmt::timestamp(j.row.created_at)}</dd>
                    <dt>"Time limit"</dt><dd>{format!("{} s on the device", j.timeout_secs)}</dd>
                    <dt>"Deliver by"</dt><dd>{fmt::timestamp(j.deliver_by)}</dd>
                    <dt>"Deliveries"</dt><dd>{j.dispatch_count}</dd>
                    <dt>"Success means"</dt><dd>{j.success_contract.clone()}</dd>
                </dl>
            </section>
            <section class="card">
                <h2>"Outcome"</h2>
                <dl class="facts">
                    <dt>"Execution"</dt><dd class="mono">{j.row.state.as_str()}</dd>
                    <dt>"Verification"</dt><dd class="mono">{j.row.verification.as_str()}</dd>
                    <dt>"Device accepted"</dt><dd>{opt_time(now, j.acknowledged_at)}</dd>
                    <dt>"Started (device clock)"</dt><dd>{j.started_at.map(fmt::timestamp).unwrap_or_else(|| "—".into())}</dd>
                    <dt>"Finished (device clock)"</dt><dd>{j.finished_at.map(fmt::timestamp).unwrap_or_else(|| "—".into())}</dd>
                    {account}
                    {exit}
                </dl>
                <ul class="notes">{notes}</ul>
            </section>
        </div>
        <section class="card">
            <h2>"Output"</h2>
            {stream_block("Standard output", j.stdout.clone())}
            {stream_block("Standard error", j.stderr.clone())}
            {result}
            {(j.stdout.is_none() && j.stderr.is_none() && (j.result.is_none() || account_only)).then(|| view! { <p class="empty">"No output received."</p> })}
        </section>
        <section class="card">
            <h2>"Lifecycle"</h2>
            <p class="muted">"Append-only. Every transition and every report the device sent, including duplicates."</p>
            <ol class="timeline">{events}</ol>
        </section>
    };
    shell(&title, ctx, Nav::Jobs, refresh, body)
}

pub fn organizations_page(ctx: &PageCtx, orgs: Vec<OrgSummary>) -> String {
    let create = ctx.is_admin.then(|| {
        view! {
            <form method="post" action="/organizations" class="inline-form card">
                <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                <label>"New organization"<input type="text" name="name" required=true maxlength="200"/></label>
                <button type="submit">"Create"</button>
            </form>
        }
    });
    let list = if orgs.is_empty() {
        view! { <p class="empty">"No organizations yet."</p> }.into_any()
    } else {
        let rows = orgs
            .into_iter()
            .map(|o| {
                let href = format!("/organizations/{}", o.id);
                let sites = o.sites.iter().map(|s| s.name.clone()).collect::<Vec<_>>().join(", ");
                view! {
                    <tr>
                        <td data-label="Organization"><a href=href><strong>{o.name}</strong></a></td>
                        <td data-label="Sites">{sites}</td>
                        <td data-label="Devices">{o.device_count}</td>
                    </tr>
                }
            })
            .collect_view();
        view! {
            <table class="list">
                <thead><tr><th scope="col">"Organization"</th><th scope="col">"Sites"</th><th scope="col">"Devices"</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
        }
        .into_any()
    };
    let body = view! {
        <h1>"Organizations"</h1>
        {create}
        {list}
    };
    shell("Organizations", ctx, Nav::Organizations, None, body)
}

pub(crate) fn revealed_box(r: RevealedSecret) -> impl IntoView {
    if let Some(commands) = r.commands {
        return view! {
            <section class="card reveal" aria-labelledby="enrollment-ready">
                <h2 id="enrollment-ready">{r.label}</h2>
                <p>"Keep this page open during setup. The token is shown once."</p>
                <p>{r.hint}</p>
                <label for="enrollment-token">"Enrollment token"</label>
                <input id="enrollment-token" class="mono enrollment-token" type="text" value=r.secret readonly autocomplete="off" spellcheck="false"/>
                <div class="copy-controls">
                    <button id="copy-token" type="button" class="secondary" hidden>"Copy token"</button>
                    <span id="token-status" role="status"></span>
                </div>
                <h3>"On the Windows device"</h3>
                <p>"Under "<a href="#enroll-device">"Manual setup downloads"</a>", save the signed agent and SHA256SUMS to the same folder. Open PowerShell as administrator in that folder."</p>
                <p><a href="/downloads/Install-Flyw8t.ps1" download="Install-Flyw8t.ps1">"Download setup file"</a>" and save it beside the agent and SHA256SUMS. Run this command, then paste the token at the prompt."</p>
                <pre class="output"><code>{r".\Install-Flyw8t.ps1"}</code></pre>
                <p class="hint">"If Windows blocks unsigned scripts, follow the "
                    <a href="https://github.com/spilloid/flyw8t/blob/main/docs/beta-trial.md#2-enroll-the-agent-locally">"manual signed-agent instructions"</a>"."</p>
                <details><summary>"Manual setup commands"</summary>
                <label for="enrollment-commands">"PowerShell setup commands"</label>
                <textarea id="enrollment-commands" class="code" rows="9" wrap="off" readonly spellcheck="false">{textarea_text(&commands)}</textarea>
                <div class="copy-controls">
                    <button id="copy-commands" type="button" hidden>"Copy setup commands"</button>
                    <span id="commands-status" role="status"></span>
                </div>
                <p>"Paste the commands into PowerShell. When prompted, copy and paste the enrollment token."</p>
                <p class="hint">"To copy manually, select a field and use Ctrl+A, then Ctrl+C, or your device’s Select All and Copy commands."</p>
                </details>
                <p>"After setup, open "<a href="/devices">"Devices"</a>" and check for Connected · live."</p>
                <script inner_html=crate::ENROLLMENT_COPY_JS></script>
            </section>
        }.into_any();
    }
    view! {
        <section class="card reveal" role="alert">
            <h2>{r.label}</h2>
            <p><strong>"Copy it now. It is shown once and only its hash is stored."</strong></p>
            <pre class="output secret">{r.secret}</pre>
            <p class="muted">{r.hint}</p>
        </section>
    }
    .into_any()
}

/// The input for one field's value: a list for choices and yes/no, a password box for secrets, text otherwise.
fn field_input(kind: &str, choices: &[String], current: Option<&str>) -> AnyView {
    match kind {
        "boolean" => {
            let sel = |v: &str| current == Some(v);
            view! {
                <select name="value" aria-label="Value">
                    <option value="">"(clear)"</option>
                    <option value="true" selected=sel("true")>"Yes"</option>
                    <option value="false" selected=sel("false")>"No"</option>
                </select>
            }
            .into_any()
        }
        "choice" => {
            let opts = choices
                .iter()
                .map(|c| {
                    let selected = current == Some(c.as_str());
                    view! { <option value=c.clone() selected=selected>{c.clone()}</option> }
                })
                .collect_view();
            view! { <select name="value" aria-label="Value"><option value="">"(clear)"</option>{opts}</select> }.into_any()
        }
        "secret" => view! {
            <input type="password" name="value" maxlength="1000" autocomplete="off" placeholder="New secret (blank clears)" aria-label="Value"/>
        }
        .into_any(),
        "number" => view! {
            <input type="text" inputmode="decimal" name="value" maxlength="40" value=current.unwrap_or("").to_string() aria-label="Value"/>
        }
        .into_any(),
        _ => view! {
            <input type="text" name="value" maxlength="1000" value=current.unwrap_or("").to_string() aria-label="Value"/>
        }
        .into_any(),
    }
}

fn source_label(source: &str) -> &'static str {
    match source {
        "device" => "set on this device",
        "site" => "from the site",
        "organization" => "from the organization",
        "global" => "global",
        "default" => "default",
        _ => "not set",
    }
}

/// Custom fields as they apply to an organization (`scope = "organization"`), a site (`"site"`) or a device
/// (`"device"`).
pub fn fields_card(
    ctx: &PageCtx,
    fields: &[ResolvedField],
    scope: &'static str,
    target: uuid::Uuid,
) -> AnyView {
    if fields.is_empty() {
        return ().into_any();
    }
    let rows = fields
        .iter()
        .map(|f| {
            let value = match &f.value {
                Some(v) => view! { <span class=if v.secret { "mono" } else { "" }>{v.display.clone()}</span> }.into_any(),
                None => view! { <span class="muted">"—"</span> }.into_any(),
            };
            let missing = f.missing.then(|| view! { " " <span class="badge bad">"required"</span> });
            let source = format!("{} ", source_label(f.source));
            let history = f.settable_here.then(|| {
                let href = format!("/fields/{}/history?scope={scope}&target={target}", f.id);
                view! { <a href=href class="small">"history"</a> }
            });
            let edit = (f.settable_here && f.can_edit).then(|| {
                let url = format!("/fields/{}/value", f.id);
                let own = if f.kind == "secret" { None } else { f.own.as_ref().map(|v| v.display.clone()) };
                view! {
                    <form method="post" action=url class="inline-form">
                        <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                        <input type="hidden" name="scope" value=scope/>
                        <input type="hidden" name="target" value=target.to_string()/>
                        {field_input(&f.kind, &f.choices, own.as_deref())}
                        <button type="submit">"Set"</button>
                    </form>
                }
            });
            view! {
                <tr>
                    <td data-label="Field"><strong>{f.label.clone()}</strong>{missing}<div class="muted small mono">{f.key.clone()}</div></td>
                    <td data-label="Value">{value}<div class="muted small">{source}{history}</div></td>
                    <td data-label="Set here">{edit}</td>
                </tr>
            }
        })
        .collect_view();
    view! {
        <section>
            <h2>"Custom fields"</h2>
            <p class="muted">"Device values override the site's, which override the organization's, which override global values and defaults. Secret values are never shown again once set."</p>
            <table class="list">
                <thead><tr><th scope="col">"Field"</th><th scope="col">"Value"</th><th scope="col">"Set here"</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </section>
    }
    .into_any()
}

pub fn fields_page(
    ctx: &PageCtx,
    defs: Vec<FieldDefView>,
    missing: Vec<MissingRequired>,
    secrets_enabled: bool,
) -> String {
    let none = defs.is_empty();
    let rows = defs
        .iter()
        .map(|d| {
            let archived = d.archived.then(|| view! { " " <span class="badge neutral">"archived"</span> });
            let req = d.required_at.as_deref().map(|r| format!("required for every {r}")).unwrap_or_default();
            let tech = if d.technician_can_edit { "technicians may edit" } else { "admins only" };
            let global = d.scopes.iter().any(|s| s == "global").then(|| {
                let current = d.global.as_ref().map(|v| v.display.clone());
                let shown = current.clone().unwrap_or_else(|| "—".into());
                let edit = (!d.archived).then(|| {
                    let url = format!("/fields/{}/value", d.id);
                    let own = if d.kind == "secret" { None } else { current.clone() };
                    view! {
                        <form method="post" action=url class="inline-form">
                            <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                            <input type="hidden" name="scope" value="global"/>
                            {field_input(&d.kind, &d.choices, own.as_deref())}
                            <button type="submit">"Set"</button>
                        </form>
                    }
                });
                let history = format!("/fields/{}/history?scope=global", d.id);
                view! { <div>{shown}" "<a href=history class="small">"history"</a></div>{edit} }
            });
            let archive = (!d.archived).then(|| {
                let url = format!("/admin/fields/{}/archive", d.id);
                view! {
                    <form method="post" action=url>
                        <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                        <button type="submit" class="link">"Archive"</button>
                    </form>
                }
            });
            let choices = (!d.choices.is_empty()).then(|| format!(" · {}", d.choices.join(", ")));
            let default = d.default_value.clone().map(|v| format!(" · default {v}"));
            view! {
                <tr>
                    <td data-label="Field"><strong>{d.label.clone()}</strong>{archived}<div class="mono small">{d.key.clone()}</div></td>
                    <td data-label="Kind">{d.kind.clone()}{choices}{default}<div class="muted small">{d.scopes.join(", ")}" · "{tech}" "{req}</div></td>
                    <td data-label="Global value">{global}</td>
                    <td data-label="">{archive}</td>
                </tr>
            }
        })
        .collect_view();
    let missing_view = (!missing.is_empty()).then(|| {
        let items = missing
            .into_iter()
            .map(|m| {
                let base = if m.level == "organization" { "/organizations" } else { "/devices" };
                let links = m
                    .targets
                    .iter()
                    .map(|(id, name)| {
                        let href = format!("{base}/{id}");
                        view! { <a href=href>{name.clone()}</a>" " }
                    })
                    .collect_view();
                let more = (m.total > m.targets.len()).then(|| format!(" and {} more", m.total - m.targets.len()));
                view! {
                    <li><strong>{m.label.clone()}</strong>{format!(" — {} {}(s) missing: ", m.total, m.level)}{links}{more}</li>
                }
            })
            .collect_view();
        view! {
            <section class="card">
                <h2>"Required values missing"</h2>
                <ul class="plain">{items}</ul>
            </section>
        }
    });
    let no_key = (!secrets_enabled).then(|| {
        view! { <p class="flash bad">"Secret fields can be defined, but no secret value can be stored until FLYW8T_FIELD_KEY is set on the server."</p> }
    });
    let scope_boxes = [("global", "Global"), ("organization", "Organization"), ("site", "Site"), ("device", "Device")]
        .into_iter()
        .map(|(v, l)| view! { <label class="inline"><input type="checkbox" name="scope" value=v/>{l}</label> })
        .collect_view();
    let body = view! {
        <h1>"Administration"</h1>
        {admin_tabs("/admin/fields")}
        <h2>"Custom fields"</h2>
        <p class="lead">"Values scripts will read: set globally, per organization, per site or per device. The most specific value wins. Every change is kept."</p>
        {no_key}
        {missing_view}
        {none.then(|| view! { <p class="empty">"No fields yet. Define one below."</p> })}
        <section hidden=none>
            <table class="list">
                <thead><tr><th scope="col">"Field"</th><th scope="col">"Kind"</th><th scope="col">"Global value"</th><th scope="col"><span class="sr">"Archive"</span></th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </section>
        <section class="card">
            <h2>"Define a field"</h2>
            <form method="post" action="/admin/fields" class="stack">
                <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                <label>"Key (scripts use it)"<input type="text" name="key" required=true maxlength="40" pattern="[a-z][a-z0-9_]*" placeholder="backup_share"/></label>
                <label>"Label"<input type="text" name="label" required=true maxlength="100" placeholder="Backup share"/></label>
                <label>"Kind"<select name="kind">
                    <option value="text">"Text"</option>
                    <option value="number">"Number"</option>
                    <option value="boolean">"Yes / no"</option>
                    <option value="choice">"Choice"</option>
                    <option value="secret">"Secret"</option>
                </select></label>
                <label>"Choices (for a choice field, separated by commas)"<input type="text" name="choices" maxlength="2000"/></label>
                <fieldset><legend>"May be set"</legend>{scope_boxes}</fieldset>
                <label>"Required"<select name="required_at">
                    <option value="">"No"</option>
                    <option value="organization">"Every organization must set its own"</option>
                    <option value="device">"Every device must have a value (inherited counts)"</option>
                </select></label>
                <label>"Default (not for secrets)"<input type="text" name="default_value" maxlength="1000"/></label>
                <label class="inline"><input type="checkbox" name="technician_can_edit" value="yes"/>" Technicians may set organization and device values"</label>
                <button type="submit">"Define"</button>
            </form>
        </section>
    };
    shell("Custom fields", ctx, Nav::Admin, None, body)
}

pub fn field_history_page(
    ctx: &PageCtx,
    label: &str,
    key: &str,
    scope: &str,
    back: &str,
    rows: Vec<FieldHistoryRow>,
) -> String {
    let body_rows = rows
        .into_iter()
        .map(|r| {
            let value = match r.display {
                Some(v) => view! { <span>{v}</span> }.into_any(),
                None => view! { <span class="muted">"cleared"</span> }.into_any(),
            };
            view! {
                <tr>
                    <td data-label="When"><time datetime=fmt::iso(r.set_at)>{fmt::timestamp(r.set_at)}</time></td>
                    <td data-label="Value">{value}</td>
                    <td data-label="By">{r.set_by}</td>
                </tr>
            }
        })
        .collect_view();
    let title = format!("{label}: history");
    let body = view! {
        <p class="crumbs"><a href=back.to_string()>"Back"</a>" / "</p>
        <h1>{title.clone()}</h1>
        <p class="muted">{format!("{key}, {scope} value. Newest first. Secret values are never shown.")}</p>
        <table class="list">
            <thead><tr><th scope="col">"When"</th><th scope="col">"Value"</th><th scope="col">"By"</th></tr></thead>
            <tbody>{body_rows}</tbody>
        </table>
    };
    shell(&title, ctx, Nav::Admin, None, body)
}

pub fn organization_page(
    ctx: &PageCtx,
    org: OrgSummary,
    tokens: Vec<EnrollmentTokenView>,
    revealed: Option<RevealedSecret>,
    fields: Vec<ResolvedField>,
    desktop_policy: Option<OrganizationDesktopPolicy>,
) -> String {
    // A one-time enrollment secret has its own, copy-only script policy.
    let enhance = revealed.is_none();
    let now = ctx.now;
    let id = org.id;
    let hosted = ctx.role == flyw8t_domain::Role::HostedViewer.as_str();
    let add_site = ctx.is_admin.then(|| {
        let url = format!("/organizations/{id}/sites");
        view! {
            <form method="post" action=url class="inline-form">
                <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                <label>"Add site"<input type="text" name="name" required=true maxlength="200"/></label>
                <button type="submit">"Add"</button>
            </form>
        }
    });
    let enroll_form = ctx.can_enroll.then(|| {
        let url = format!("/organizations/{id}/enrollment-tokens");
        if hosted {
            return view! {
                <p>"Download a one-device installer and open it on the Windows PC. Setup asks for administrator approval on that PC."</p>
                <form method="post" action=url class="inline-form">
                    <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                    <label>"Valid for"<select name="ttl_minutes">
                        <option value="15">"15 minutes"</option>
                        <option value="60" selected=true>"1 hour"</option>
                    </select></label>
                    <button type="submit" name="download" value="windows">"Download Windows installer"</button>
                    <button type="submit" class="secondary">"Create manual token"</button>
                </form>
            }.into_any();
        }
        let return_to_setup = revealed.as_ref().and_then(|r| r.commands.as_ref()).map(|_| {
            view! { <p><a href="#enrollment-ready">"Return to your setup commands"</a></p> }
        });
        let site_opts = org
            .sites
            .iter()
            .map(|s| view! { <option value=s.id.to_string()>{s.name.clone()}</option> })
            .collect_view();
        view! {
            <p>"Choose the site, download the installer, and open it on the Windows PC. Setup shows the destination and asks for administrator approval."</p>
            {return_to_setup}
            <form id="windows-enrollment-form" method="post" action=url class="inline-form">
                <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                <label>"Site"<select name="site"><option value="">"(none)"</option>{site_opts}</select></label>
                <label>"Valid for"<select name="ttl_minutes">
                    <option value="15">"15 minutes"</option>
                    <option value="60" selected=true>"1 hour"</option>
                    <option value="480">"8 hours"</option>
                    <option value="1440">"24 hours"</option>
                </select></label>
                <label>"Devices"<input type="number" name="max_uses" value="1" min="1" max="100"/></label>
                <button type="submit" name="download" value="windows">"Download Windows installer"</button>
                <button type="submit" class="secondary">"Create manual token"</button>
            </form>
            <p class="hint">"The installer contains the enrollment token. Share it only with the people setting up these PCs."</p>
            <details>
                <summary>"Deploy quietly with Intune or Group Policy"</summary>
                <p>"Run the downloaded package as SYSTEM or from an elevated process."</p>
                <pre><code>"Flyw8t-Setup-x64.exe --quiet"</code></pre>
                <p class="hint">"Set the device count and validity for your rollout before downloading."</p>
                <button type="submit" form="windows-enrollment-form" name="download" value="intune">"Download Intune bundle"</button>
                <p class="hint">"Includes the .intunewin app, matching detection script, and Intune settings."</p>
                <button type="submit" form="windows-enrollment-form" name="download" value="intune-detection" class="secondary">"Download Intune detection script"</button>
                <p class="hint">"Use the same site selection for the installer and detection script."</p>
            </details>
            <details>
                <summary>"Manual setup downloads"</summary>
                {windows_downloads("agent", "Download signed Windows agent (x64)")}
            </details>
        }.into_any()
    });
    let token_rows = tokens
        .into_iter()
        .map(|t| {
            let status = if t.revoked {
                "revoked".to_string()
            } else if t.expires_at <= now {
                "expired".to_string()
            } else if t.uses >= t.max_uses {
                "used up".to_string()
            } else {
                format!("active, expires {}", fmt::ago(now, t.expires_at).replace(" ago", "").replace("in the future (clock skew)", "soon"))
            };
            let revoke = (!t.revoked && t.expires_at > now && t.uses < t.max_uses && ctx.can_enroll).then(|| {
                let url = format!("/organizations/{id}/enrollment-tokens/{}/revoke", t.id);
                view! {
                    <form method="post" action=url class="inline-form">
                        <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                        <button type="submit" class="link">"Revoke"</button>
                    </form>
                }
            });
            view! {
                <tr>
                    <td data-label="Created">{time_cell(now, t.created_at)}" · "{t.created_by.clone()}</td>
                    <td data-label="Site">{t.site.clone().unwrap_or_else(|| "—".into())}</td>
                    <td data-label="Uses">{format!("{} / {}", t.uses, t.max_uses)}</td>
                    <td data-label="Status">{status}{revoke}</td>
                </tr>
            }
        })
        .collect_view();
    if hosted {
        let body = view! {
            <p class="crumbs"><a href="/workspace-devices">"Workspace devices"</a></p>
            <h1>{org.name.clone()}</h1>
            {revealed.map(revealed_box)}
            <section class="card" id="enroll-device">
                <h2>"Enroll a Windows device"</h2>
                {enroll_form}
            </section>
            <section>
                <h2>"Enrollment tokens"</h2>
                <table class="list">
                    <thead><tr><th scope="col">"Created"</th><th scope="col">"Site"</th><th scope="col">"Uses"</th><th scope="col">"Status"</th></tr></thead>
                    <tbody>{token_rows}</tbody>
                </table>
            </section>
        };
        return console_frame(&org.name, ctx, Nav::Devices, None, None, enhance, body);
    }
    let sites = org
        .sites
        .iter()
        .map(|s| {
            let href = format!("/sites/{}", s.id);
            view! { <li><a href=href>{s.name.clone()}</a></li> }
        })
        .collect_view();
    let devices_href = format!("/devices?org={id}");
    let update_policy = org.automatic_agent_updates;
    let update_policy_form = ctx.is_admin.then(|| view! {
        <form method="post" action=format!("/organizations/{id}/agent-update-policy") class="inline-form">
            <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
            <label>"Organization policy"<select name="policy">
                <option value="enabled" selected=update_policy>"Enabled"</option>
                <option value="paused" selected=!update_policy>"Paused"</option>
            </select></label>
            <button type="submit">"Save policy"</button>
        </form>
    });
    let rename = ctx.is_admin.then(|| {
        let url = format!("/organizations/{id}/rename");
        view! {
            <details class="card">
                <summary>"Rename this organization"</summary>
                <form method="post" action=url class="inline-form">
                    <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                    <label>"Name"<input type="text" name="name" required=true maxlength="200" value=org.name.clone()/></label>
                    <button type="submit">"Rename"</button>
                </form>
                <p class="hint">"Devices, history and the audit trail keep their link to it; only the name shown changes."</p>
            </details>
        }
    });
    let body = view! {
        <p class="crumbs"><a href="/organizations">"Organizations"</a>" / "</p>
        <h1>{org.name.clone()}</h1>
        {revealed.map(revealed_box)}
        <div class="grid">
            <section class="card">
                <h2>"Sites"</h2>
                <ul class="plain">{sites}</ul>
                {add_site}
                <p><a href=devices_href>{format!("{} device(s) →", org.device_count)}</a></p>
            </section>
            <section class="card" id="enroll-device">
                <h2>"Enroll a Windows device"</h2>
                {enroll_form}
            </section>
        </div>
        {desktop_policy.map(|policy| organization_desktop_policy(ctx, id, policy))}
        <details id="agent-update-policy" class="card">
            <summary>"Automatic agent updates · "{if update_policy { "Enabled" } else { "Paused" }}</summary>
            <p class="hint">"This policy applies when signed automatic updates are available. Pausing covers the whole organization. Devices keep their own opt-outs."</p>
            {update_policy_form}
        </details>
        {fields_card(ctx, &fields, "organization", id)}
        {rename}
        <section>
            <h2>"Enrollment tokens"</h2>
            <table class="list">
                <thead><tr><th scope="col">"Created"</th><th scope="col">"Site"</th><th scope="col">"Uses"</th><th scope="col">"Status"</th></tr></thead>
                <tbody>{token_rows}</tbody>
            </table>
        </section>
    };
    console_frame(
        &org.name,
        ctx,
        Nav::Organizations,
        None,
        None,
        enhance,
        body,
    )
}

fn organization_desktop_policy(
    ctx: &PageCtx,
    id: uuid::Uuid,
    policy: OrganizationDesktopPolicy,
) -> impl IntoView {
    let edit = policy.can_edit.then(|| view! {
        <form method="post" action=format!("/organizations/{id}/desktop-policy") class="inline-form">
            <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
            <input type="hidden" name="revision" value=policy.revision.to_string()/>
            <label><input type="checkbox" name="policy" value="enabled" checked=policy.approval_required/>" Require user approval on every workstation"</label>
            <button type="submit">"Save policy"</button>
        </form>
    });
    view! {
        <section id="desktop-policy" class="card">
            <h2>"Remote desktop"</h2>
            {edit}
            <p class="hint">{
                if policy.approval_required {
                    "Everyone needs the workstation user's permission to view or control the desktop."
                } else {
                    "Workstations ask for approval by default. Requiring approval for everyone clears existing unattended access exceptions."
                }
            }</p>
        </section>
    }
}

pub fn workspace_devices_page(
    ctx: &PageCtx,
    organizations: Vec<OrgRef>,
    devices: Vec<DeviceRow>,
    endpoint_limit: i64,
) -> String {
    let sections = organizations.into_iter().map(|org| {
        let devices: Vec<_> = devices.iter().filter(|device| device.organization.id == org.id).collect();
        let occupied = devices.len();
        let rows = devices.into_iter().map(|device| {
            let retire = format!("/devices/{}/retire", device.id);
            view! {
                <tr>
                    <td data-label="Device">{device.name().to_owned()}</td>
                    <td data-label="Retire">
                        <form method="post" action=retire class="inline-form">
                            <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                            <label><input type="checkbox" name="confirm" value="yes" required=true/>"Release this device's seat"</label>
                            <button type="submit" class="secondary">"Retire device"</button>
                        </form>
                    </td>
                </tr>
            }
        }).collect_view();
        view! {
            <section class="card">
                <h2>{org.name}</h2>
                <p>{format!("{occupied} of {endpoint_limit} endpoint seats used")}</p>
                <a class="button" href=format!("/organizations/{}#enroll-device", org.id)>"Enroll a Windows device"</a>
                <table class="list">
                    <thead><tr><th scope="col">"Device"</th><th scope="col">"Retire"</th></tr></thead>
                    <tbody>{rows}</tbody>
                </table>
            </section>
        }
    }).collect_view();
    shell(
        "Workspace devices",
        ctx,
        Nav::Devices,
        None,
        view! {
            <h1>"Workspace devices"</h1>
            {sections}
        },
    )
}

pub fn site_page(ctx: &PageCtx, site: SitePage, fields: Vec<ResolvedField>) -> String {
    let org_href = format!("/organizations/{}", site.organization.id);
    let none = site.devices.is_empty();
    let installer = ctx.can_enroll.then(|| view! {
        <form method="post" action=format!("/organizations/{}/enrollment-tokens", site.organization.id) class="inline-form">
            <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
            <input type="hidden" name="site" value=site.id.to_string()/>
            <button type="submit" name="download" value="windows">"Download Windows installer"</button>
        </form>
        <p class="hint">"The installer enrolls one PC at this site and is valid for one hour."</p>
    });
    let rename = ctx.is_admin.then(|| {
        let url = format!("/sites/{}/rename", site.id);
        view! {
            <details class="card">
                <summary>"Rename this site"</summary>
                <form method="post" action=url class="inline-form">
                    <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                    <label>"Name"<input type="text" name="name" required=true maxlength="200" value=site.name.clone()/></label>
                    <button type="submit">"Rename"</button>
                </form>
            </details>
        }
    });
    let devices = site
        .devices
        .iter()
        .map(|d| {
            let href = format!("/devices/{}", d.id);
            view! { <li><a href=href>{d.name.clone()}</a></li> }
        })
        .collect_view();
    let body = view! {
        <p class="crumbs"><a href="/organizations">"Organizations"</a>" / "<a href=org_href>{site.organization.name.clone()}</a>" / "</p>
        <h1>{site.name.clone()}</h1>
        <a class="tile network-site-link" href=format!("/network?site={}",site.id)>
            <strong>"Network operations"</strong>
            <span>{format!("{} assets · {} collectors",site.network_assets,site.network_collectors)}</span>
            <span class="small">"Inventory, discovery history and device access →"</span>
        </a>
        <section class="card">
            <h2>"Devices"</h2>
            {installer}
            {none.then(|| view! { <p class="empty">"No devices in this site."</p> })}
            <ul class="plain">{devices}</ul>
        </section>
        {fields_card(ctx, &fields, "site", site.id)}
        {rename}
    };
    shell(&site.name, ctx, Nav::Organizations, None, body)
}

/// The administration pages, as tabs.
fn admin_tabs(active: &'static str) -> impl IntoView {
    let tabs = [
        ("/admin", "Users and API tokens"),
        ("/admin/fields", "Custom fields"),
        ("/admin/trust", "Script trust"),
    ]
    .into_iter()
    .map(|(href, label)| {
        let current = (href == active).then_some("page");
        view! { <a href=href aria-current=current>{label}</a> }
    })
    .collect_view();
    view! { <nav class="tabs" aria-label="Administration">{tabs}</nav> }
}

pub fn admin_page(
    ctx: &PageCtx,
    users: Vec<UserRow>,
    tokens: Vec<ApiTokenRow>,
    orgs: Vec<OrgRef>,
    revealed: Option<RevealedSecret>,
    oidc: bool,
    reauth_for_mcp: bool,
) -> String {
    let now = ctx.now;
    let user_rows = users
        .into_iter()
        .map(|u| {
            view! {
                <tr>
                    <td data-label="User"><a href=format!("/admin/users/{}", u.id)>{u.display_name.clone()}</a><div class="muted">{u.email.clone()}</div></td>
                    <td data-label="Role">{u.role.clone()}{u.disabled.then(|| view! { " "<span class="badge bad">"Disabled"</span> })}</td>
                    <td data-label="Organizations">{if u.role == "admin" { "all".to_string() } else { u.organizations.join(", ") }}</td>
                    <td data-label="Two-step">{mfa_cell(&u, &ctx.csrf)}</td>
                    <td data-label="Sessions">{sessions_cell(&u, &ctx.csrf)}</td>
                </tr>
            }
        })
        .collect_view();
    let org_checks = orgs
        .iter()
        .map(|o| view! { <label class="inline"><input type="checkbox" name="org" value=o.id.to_string()/>{o.name.clone()}</label> })
        .collect_view();
    let token_rows = tokens
        .into_iter()
        .map(|t| {
            let revoke = (!t.revoked).then(|| {
                let url = format!("/admin/tokens/{}/revoke", t.id);
                view! {
                    <form method="post" action=url class="inline-form">
                        <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                        <button type="submit" class="link">"Revoke"</button>
                    </form>
                }
            });
            view! {
                <tr>
                    <td data-label="Token">{t.name.clone()}<div class="mono muted">{format!("fw8_{}…", t.prefix)}</div></td>
                    <td data-label="Owner">{t.owner.clone()}</td>
                    <td data-label="Scopes" class="mono">{t.scopes.join(" ")}</td>
                    <td data-label="Last used">{opt_time(now, t.last_used_at)}</td>
                    <td data-label="Status">{if t.revoked { "revoked" } else { "active" }}{revoke}</td>
                </tr>
            }
        })
        .collect_view();
    let body = view! {
        <h1>"Administration"</h1>
            {oidc.then(||view!{<p><a href="/admin/directory">"Directory sign-in and provisioning"</a></p>})}
        {admin_tabs("/admin")}
        {revealed.map(revealed_box)}
        <section>
            <h2>"Users"</h2>
            <table class="list">
                <thead><tr><th scope="col">"User"</th><th scope="col">"Role"</th><th scope="col">"Organizations"</th><th scope="col">"Two-step"</th><th scope="col">"Sessions"</th></tr></thead>
                <tbody>{user_rows}</tbody>
            </table>
            <details class="card">
            <summary>"Add a user"</summary>
            <form method="post" action="/admin/users" class="stack">
                <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                <div class="cols">
                    <label>"Email"<input type="email" name="email" required=true/></label>
                    <label>"Name"<input type="text" name="display_name" required=true maxlength="200"/></label>
                </div>
                <label>"Initial password (12+ characters)"<input type="password" name="password" required=true minlength="12" autocomplete="new-password"/></label>
                <label>"Role"<select name="role">
                    <option value="technician">"Technician — view and run diagnostics in assigned organizations"</option>
                    <option value="readonly">"Read-only — view assigned organizations"</option>
                    <option value="admin">"Administrator — everything, every organization"</option>
                </select></label>
                <fieldset><legend>"Organizations (ignored for administrators)"</legend>{org_checks}</fieldset>
                <button type="submit">"Create user"</button>
            </form>
            </details>
        </section>
        <section>
            <h2>"API tokens"</h2>
            <form id="mcp-client" method="post" action="/admin/tokens" class="card stack">
                <h3>"Connect an MCP client"</h3>
                <p>"The client can request screenshots during a shared support session. The participant chooses whether to allow them."</p>
                <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                <input type="hidden" name="scope" value="support:screenshot"/>
                <input type="hidden" name="ttl_days" value="30"/>
                {if reauth_for_mcp {
                    view! { <a href="/login/oidc?resume=mcp">"Confirm organization sign-in to continue"</a> }.into_any()
                } else {
                    view! { <label>"Name shown to the participant"<input name="name" value="Codex" required=true maxlength="100"/></label>
                        <button type="submit">"Create 30-day screenshot token"</button> }.into_any()
                }}
            </form>
            <p class="muted">"For integrations such as AnchorDesk. A token acts as the user who created it, never with more access than that user; its scopes can only narrow it."</p>
            <table class="list">
                <thead><tr><th scope="col">"Token"</th><th scope="col">"Owner"</th><th scope="col">"Scopes"</th><th scope="col">"Last used"</th><th scope="col">"Status"</th></tr></thead>
                <tbody>{token_rows}</tbody>
            </table>
            <form method="post" action="/admin/tokens" class="inline-form card">
                <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                <label>"Name"<input type="text" name="name" required=true maxlength="100" placeholder="AnchorDesk"/></label>
                <label class="inline"><input type="checkbox" name="scope" value="read" checked=true/>" read"</label>
                <label class="inline"><input type="checkbox" name="scope" value="jobs:run"/>" jobs:run"</label>
                <label class="inline"><input type="checkbox" name="scope" value="support:screenshot"/>" Attended screenshots (participant permission required)"</label>
                <label>"Expires in"<select name="ttl_days">
                    <option value="30">"30 days"</option>
                    <option value="90" selected=true>"90 days"</option>
                    <option value="365">"1 year"</option>
                </select></label>
                <button type="submit">"Create token"</button>
            </form>
        </section>
    };
    shell("Administration", ctx, Nav::Admin, None, body)
}

pub fn error_page(ctx: Option<&PageCtx>, status: u16, message: &str) -> String {
    let title = match status {
        403 => "Not allowed",
        404 => "Not found",
        400 | 422 => "Request rejected",
        409 => "Conflict",
        429 => "Slow down",
        _ => "Something went wrong",
    };
    let msg = message.to_string();
    match ctx {
        Some(ctx) => shell(
            title,
            ctx,
            Nav::Overview,
            None,
            view! { <h1>{title}</h1><p class="lead">{msg}</p><p><a href="/">"Back to overview"</a></p> },
        ),
        None => render(view! {
            <html lang="en">
                {head(format!("{title} · flyw8t"), None, None)}
                <body class="login"><main class="card narrow"><h1>{title}</h1><p>{msg}</p><p><a href="/login">"Sign in"</a></p></main></body>
            </html>
        }),
    }
}

// ---------------------------------------------------------------------------------------
// Attended support

fn support_badge_class(state: &str) -> &'static str {
    match state {
        "connected" => "badge good",
        "connecting" | "waiting" | "authorizing" | "created" => "badge busy",
        "connection_failed" => "badge bad",
        _ => "badge neutral",
    }
}

fn support_state_badge(state: &str, label: &str) -> impl IntoView {
    view! { <span class=support_badge_class(state)>{label.to_string()}</span> }
}

pub fn support_list_page(
    ctx: &PageCtx,
    sessions: Vec<SupportSessionView>,
    orgs: Vec<OrgRef>,
    invite: Option<SupportInvite>,
    device: Option<SupportDevice>,
    control_available: bool,
    mobile_enabled: bool,
) -> String {
    let now = ctx.now;
    let device_detail = device.as_ref().map(|d| (d.id, d.name.clone()));
    let invite = invite.map(|i| {
        let href = format!("/support/{}", i.session_id);
        view! {
            <section class="card reveal" role="alert">
                <h2>"Invitation ready"</h2>
                <p>"Read this code to the person you are helping, or send them the link. It works once, in one browser, for "{i.minutes}" minutes."</p>
                <p class="code-big">{i.code}</p>
                <p class="muted">"They go to "<span class="mono">{i.entry_url}</span>" and type the code, or open:"</p>
                <pre class="output secret">{i.link}</pre>
                <p><a class="button" href=href>"Open the session"</a></p>
            </section>
        }
    });
    let has_sessions = !sessions.is_empty();
    let rows = if !has_sessions {
        view! { <p class="empty">"No support sessions yet."</p> }.into_any()
    } else {
        let body = sessions
            .into_iter()
            .map(|s| {
                let href = format!("/support/{}", s.id);
                let linked = s.linked_device.map(|(id, name)| view! {
                    <div class="muted">"Linked device: "<a href=format!("/devices/{id}")>{name}</a></div>
                });
                view! {
                    <tr>
                        <td data-label="Session"><a href=href class="mono">{fmt::short_id(s.id)}</a></td>
                        <td data-label="For">{s.note.unwrap_or_else(|| "—".into())}<div class="muted">{s.organization}</div>{linked}</td>
                        <td data-label="State">{support_state_badge(s.state, s.state_label)}</td>
                        <td data-label="Created">{time_cell(now, s.created_at)}" · "{s.created_by.clone()}</td>
                    </tr>
                }
            })
            .collect_view();
        view! {
            <table class="list">
                <thead><tr><th scope="col">"Session"</th><th scope="col">"For"</th><th scope="col">"State"</th><th scope="col">"Created"</th></tr></thead>
                <tbody>{body}</tbody>
            </table>
        }
        .into_any()
    };
    let control_choice = control_available.then(|| view! {
        <label class="inline"><input type="radio" name="capability" value="control"/>" View and control (needs the helper)"</label>
    });
    let control_explanation = (ctx.can_control && !control_available).then(|| {
        view! {
            <p class="muted">"Windows helper pairing is unavailable on this server."</p>
        }
    });
    let no_orgs = orgs.is_empty().then(|| view! { <p class="flash bad">"You are not assigned to any organization, so you cannot start a session. Ask an administrator."</p> });
    let unified = mobile_enabled && device.is_none() && !orgs.is_empty();
    let phone = unified.then(|| {
        let organization = if orgs.len() == 1 {
            view! {
                <input type="hidden" name="organization" value=orgs[0].id.to_string()/>
                <span class="muted">{orgs[0].name.clone()}</span>
            }.into_any()
        } else {
            let choices = orgs.iter()
                .map(|o| view! { <option value=o.id.to_string()>{o.name.clone()}</option> })
                .collect_view();
            view! { <label>"Organization"<select name="organization" required=true>{choices}</select></label> }.into_any()
        };
        view! {
            <section class="card phone-setup">
                <h2>"Help someone"</h2>
                <p>"Send one invitation. They choose what to share and can stop at any time."</p>
                <form id="mobile-create" method="post" action="/support" class="inline-form">
                    <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                    <input type="hidden" name="capability" value="mobile"/>
                    {organization}
                    <button type="submit">"Create invitation"</button>
                </form>
                <p class="muted">"View only for up to 2 hours · Stay on your call for audio"</p>
                <details class="setup-options">
                    <summary>"Set up a phone ahead of time"</summary>
                    <p>"The link checks for browser sharing first. To install early, send this link or show the setup QR. Neither starts a session."</p>
                    <a href="/mobile">"Phone setup"</a>" · "<a href="/mobile/setup.png" download="phone-setup.png">"Download setup QR"</a>
                </details>
            </section>
        }
    });
    let org_options = orgs
        .into_iter()
        .map(|o| view! { <option value=o.id.to_string()>{o.name}</option> })
        .collect_view();
    let request = match device {
        Some(d) => view! {
            <p>"Send an invitation to the person at "<strong>{d.name}</strong>". The participant chooses the source to share."</p>
            <form method="post" action="/support" class="inline-form">
                <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                <input type="hidden" name="device" value=d.id.to_string()/>
                <input type="hidden" name="organization" value=d.organization.id.to_string()/>
                <label>"Who are you helping? (optional)"<input type="text" name="note" maxlength="200" placeholder="Front desk, printer issue"/></label>
                <button type="submit">"Create screen-share invitation"</button>
            </form>
        }.into_any(),
        None => view! {
            <p>{if unified { "For a computer support request with a note or additional permissions." } else { "The person you are helping opens a link in their browser and chooses a tab, a window, or their screen to show you. Either person can end the session." }}</p>
            {control_explanation}
            <form method="post" action="/support" class="inline-form">
                <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                <label>"Organization"<select name="organization" required=true>{org_options}</select></label>
                <label>"Who are you helping? (optional)"<input type="text" name="note" maxlength="200" placeholder="Front desk, printer issue"/></label>
                <fieldset class="inline"><legend>"Request"</legend>
                    <label class="inline"><input type="radio" name="capability" value="view" checked=true/>" View screen"</label>
                    {control_choice}
                </fieldset>
                <button type="submit">{if unified { "Create separate request" } else { "Create invitation" }}</button>
            </form>
        }.into_any(),
    };
    let scoped = device_detail.is_some();
    let body = view! {
        {device_detail.map(|(id, name)| view! {
            <p class="crumbs"><a href=format!("/devices/{id}#device-connection-options")>{name}</a></p>
        })}
        <h1>{if scoped { "Join Session" } else { "Support" }}</h1>
        {no_orgs}
        {invite}
        {phone}
        {if unified {
            view! {
                <details class="advanced-support">
                    <summary>"Advanced support options"</summary>
                    {request}
                </details>
            }.into_any()
        } else {
            view! { <section class="card"><h2>"Start an attended session"</h2>{request}</section> }.into_any()
        }}
        {(!scoped || has_sessions).then(|| view! {
            <section>
                <h2>"Recent sessions"</h2>
                {rows}
            </section>
        })}
    };
    shell("Support", ctx, Nav::Support, None, body)
}

/// Render the one-time invitation alongside the viewer so the technician is
/// already attached when the participant approves. No second tab or redirect.
pub fn support_session_page(
    ctx: &PageCtx,
    s: SupportSessionView,
    ice_servers: &str,
    invite: Option<SupportInvite>,
) -> String {
    let title = if s.mobile {
        "Help someone".to_string()
    } else {
        format!("Support session {}", fmt::short_id(s.id))
    };
    let mobile = if s.mobile { "1" } else { "0" };
    let phone_invite = invite
        .filter(|i| {
            i.session_id == s.id && s.mobile && !s.observer && !s.terminal && s.state == "waiting"
        })
        .map(|i| {
            let qr = qr_svg(&i.link, "Scan to review the invitation");
            view! {
                <section id="mobile-invite" class="card">
                    {qr}
                    <div>
                        <h2>"Scan or send the link"</h2>
                        <p>"Keep this page open while they join."</p>
                        <input type="text" aria-label="Single-use invitation link" readonly=true autocomplete="off" spellcheck="false" id="mobile-link" value=i.link hidden=true/>
                        <div class="copy-controls">
                            <button id="copy-mobile-link" type="button">"Copy link"</button>
                            <span id="mobile-copy-status" role="status"></span>
                        </div>
                        <p>"Or read them this 9-digit join code"</p>
                        <p id="mobile-code" class="code-big">{i.code}</p>
                        <p class="muted">"Enter it at "<span class="mono">{i.entry_url}</span></p>
                        <p class="muted">"Expires in "<span id="invite-remaining">{i.minutes}" minutes"</span>" or when used."</p>
                    </div>
                </section>
            }
        });
    let hide_replace = !s.terminal && s.state != "waiting";
    let replace = (s.mobile && !s.observer).then(|| view! {
        <form method="post" action="/support" id="mobile-replace" class="inline-form" hidden=hide_replace>
            <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
            <input type="hidden" name="capability" value="mobile"/>
            <input type="hidden" name="replace" value=s.id.to_string()/>
            <button class="secondary" type="submit">"New invitation"</button>
            <span class="muted">"Replaces the previous link and join code."</span>
        </form>
    });
    let invite_ms = (s.invite_expires_at - s.now).whole_milliseconds().max(0);
    let end_url = format!("/support/{}/end", s.id);
    let live = !s.terminal;
    let end_form = live.then(|| {
        view! {
            <form method="post" action=end_url class="inline-form">
                <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                <button type="submit" class="bad" id="end-live">"End session"</button>
                {(!s.mobile).then(|| view! { <span class="muted">"Ending is immediate and the invitation can never be used again."</span> })}
            </form>
        }
    });
    let ended = s.ended_at.map(|t| {
        view! { <p class="muted">{format!("Ended {} — {}", fmt::timestamp(t), s.end_reason.clone().unwrap_or_default())}</p> }
    });
    let caps = s
        .capabilities
        .join(", ")
        .replace("view_screen", "view screen")
        .replace("control_input", "keyboard and mouse (through the helper)");
    let control = if s.capabilities.iter().any(|c| c == "control_input") {
        "1"
    } else {
        "0"
    };
    // Only the technician who created the session receives its signaling. Anyone else allowed
    // to see it (an administrator) gets its state and an End button, and no script.
    let observer = s.observer.then(|| view! {
        <p class="flash">{format!("Only {} can view this session. You can end it.", s.created_by)}</p>
    });
    let script = live && !s.observer;
    let (state, label) = if script && s.state == "connected" {
        ("checking", "Checking connection…")
    } else {
        (s.state, s.state_label)
    };
    let data_state = if s.terminal { "ended" } else { state };
    let linked = s.linked_device.map(|(id, name)| {
        view! {
            <dt>"Linked device"</dt><dd><a href=format!("/devices/{id}")>{name}</a></dd>
        }
    });
    let body = view! {
        <p class="crumbs"><a href="/support">"Support"</a>" / "</p>
        <h1>{title.clone()}" "<span id="state-badge" class=support_badge_class(state)>{label}</span></h1>
        <div id="support" data-role="technician" data-session=s.id.to_string() data-control=control data-csrf=ctx.csrf.clone() data-ice=ice_servers.to_string() data-state=data_state data-mobile=mobile data-invite-ms=invite_ms.to_string()>
            <p class="lead" id="state" aria-live="polite">{label}</p>
            <p class="muted" id="peer" aria-live="polite" hidden=true></p>
            <p class="flash bad" id="error" aria-live="assertive"></p>
            {observer}
            {ended}
            {phone_invite}
            {replace}
            {s.mobile.then(|| view! {
                <p class="phone-summary">
                    <strong>{s.organization.clone()}</strong>" · View only · "
                    <span id="phone-remaining">"Up to 2 hours"</span>
                </p>
            })}
            <dl class="facts card">
                <dt>"Organization"</dt><dd>{s.organization.clone()}</dd>
                {linked}
                <dt>"Technician"</dt><dd>{s.created_by.clone()}</dd>
                <dt>"For"</dt><dd>{s.note.clone().unwrap_or_else(|| "—".into())}</dd>
                <dt>"Granted"</dt><dd>{caps}</dd>
                <dt>"Invitation valid until"</dt><dd>{fmt::timestamp(s.invite_expires_at)}</dd>
            </dl>
            <div id="sas-box" class="card sas" hidden=true>
                <strong>{if s.mobile { "6-digit security code " } else { "Security code: " }}</strong><span id="sas" class="mono"></span>
                <p class="muted">"Ask them to read the code on their screen. If it is different, end the session immediately."</p>
            </div>
            <section id="viewer" class="card" hidden=true>
                <h2>"Their shared screen"</h2>
                {if s.mobile {
                    view! {
                        <label class="inline">"Zoom"
                            <select id="phone-zoom">
                                <option value="fit">"Fit screen"</option>
                                <option value="wide">"Full width"</option>
                                <option value="double">"Double width"</option>
                            </select>
                        </label>
                        <div id="phone-viewport" data-zoom="fit" tabindex="0" role="region" aria-label="Shared phone screen">
                            <video id="remote" autoplay=true muted=true playsinline=true></video>
                        </div>
                        <p class="muted">"Protected content may appear blank."</p>
                    }.into_any()
                } else {
                    view! {
                        <video id="remote" autoplay=true muted=true playsinline=true></video>
                        <p id="screenshot-status" class="muted" role="status" hidden=true></p>
                    }.into_any()
                }}
                <details id="connection-details">
                    <summary>"Connection details"</summary>
                    <dl class="facts">
                        <dt>"Route"</dt><dd id="connection-route">"Unavailable"</dd>
                        <dt>"Session ID"</dt><dd class="mono">{s.id.to_string()}</dd>
                    </dl>
                </details>
            </section>
            {end_form}
            <noscript><p class="flash bad">"Viewing a shared screen needs JavaScript."</p></noscript>
        </div>
    };
    shell_with(
        &title,
        ctx,
        Nav::Support,
        None,
        script.then_some(support_script_url()),
        body,
    )
}

// An edge or browser cache may keep the previous ICE policy implementation
// across a deployment. Both peers need the script embedded with this HTML.
fn support_script_url() -> &'static str {
    static URL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        use base64::Engine;
        let digest = ring::digest::digest(&ring::digest::SHA256, crate::SUPPORT_JS.as_bytes());
        let version = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
        format!("/static/support.js?v={version}")
    });
    URL.as_str()
}

/// The participant's pages: no account, no navigation.
fn participant_shell(title: &str, script: bool, body: impl IntoView + 'static) -> String {
    render(view! {
        <html lang="en">
            {head(format!("{title} · flyw8t"), None, script.then_some(support_script_url()))}
            <body class="login">
                <main class="card narrow">{body}</main>
            </body>
        </html>
    })
}

pub fn support_handoff_page(ctx: &PageCtx, handoff: uuid::Uuid) -> String {
    shell(
        "Ticket support",
        ctx,
        Nav::Support,
        None,
        view! {
            <h1>"Ticket support"</h1>
            <p>"Create an invitation and share it with the person you’re helping. They decide whether to share their screen."</p>
            <form method="post" action=format!("/support/handoff/{handoff}")>
                <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                <button type="submit">"Create screen-view invitation"</button>
            </form>
        },
    )
}

fn android_download(apk_available: bool) -> impl IntoView {
    if apk_available {
        view! {
            <p><a class="button" href="/mobile/android.apk" download="">"Download for Android"</a></p>
            <p>"Open the download and tap Install. If your phone blocks it, leave your protections on and tell the person helping you."</p>
        }.into_any()
    } else {
        view! { <p>"The download is unavailable. You can still use the support app if it’s installed."</p> }.into_any()
    }
}

/// Advance setup is independent of joining and cannot redeem invitations.
pub fn mobile_page(apk_available: bool, apple_mobile: bool) -> String {
    let title = if apple_mobile {
        "Set up an iPhone or iPad"
    } else {
        "Set up phone support"
    };
    participant_shell(
        title,
        false,
        view! {
            <div class="phone-install">
                <p class="muted">"Phone support"</p>
                <h1>{title}</h1>
                <p>"This is setup only. Nothing is being shared."</p>
                {if apple_mobile {
                    view! { <p>"Open your invitation directly in Safari. If your device supports screen sharing, you can join without installing an app."</p> }.into_any()
                } else {
                    android_download(apk_available).into_any()
                }}
                <p>"On the call, open the invitation and check who’s asking before you share."</p>
            </div>
        },
    )
}

pub fn join_page(apple: bool, android: bool, available: bool) -> String {
    let fallback = if apple {
        view! {
            <p>"On this iPhone or iPad, open the invitation in Safari if you haven’t already."</p>
            <p>"If this message remains in Safari, screen sharing is unavailable in this browser."</p>
            <p>"Tell your technician what appears under Browser details. Keep your join code private."</p>
        }.into_any()
    } else if android {
        view! {
            <p><button type="button" id="open-app" hidden=true>"Open the support app"</button></p>
            <p>"You can also open the support app and enter the 9-digit code from your helper."</p>
            <details class="setup-options">
                <summary>"Need the app? Install it here"</summary>
                {android_download(available)}
                <p>"After installing, tap the original invitation again and open it in the support app."</p>
            </details>
        }.into_any()
    } else {
        view! { <p>"Open the same invitation in a browser that supports screen sharing, such as Chrome on a computer."</p> }.into_any()
    };
    participant_shell(
        "Join support",
        true,
        view! {
            <div class="phone-install" id="join-screen">
                <p class="muted">"Phone support"</p>
                <h1>"Get help with this screen"</h1>
                <p id="join-hint" role="status">"Check who’s asking before you decide. Nothing is shared yet."</p>
                <form method="post" action="/join" id="join-request" class="stack" autocomplete="off" hidden=true>
                    <label id="manual-code">"9-digit join code"
                        <input name="code" type="text" inputmode="numeric" autocomplete="off" required=true maxlength="11" pattern="[0-9]{3} ?[0-9]{3} ?[0-9]{3}" placeholder="123 456 789"/>
                    </label>
                    <button type="submit">"Review request"</button>
                </form>
                <div id="join-fallback" hidden=true>
                    {fallback}
                    <p class="muted">"Opening this page didn’t use the invitation or share anything."</p>
                    <details>
                        <summary>"Browser details"</summary>
                        <p id="missing-features"></p>
                    </details>
                </div>
                <noscript>"Open your invitation in a browser with JavaScript enabled."</noscript>
            </div>
        },
    )
}

pub fn join_error(message: &str) -> String {
    participant_shell(
        "Join support",
        false,
        view! {
            <h1>"Couldn’t join"</h1>
            <p role="alert">{message.to_owned()}</p>
            <p>"Nothing was shared."</p>
            <a href="/join">"Enter a join code"</a>
        },
    )
}

pub fn join_review(
    id: uuid::Uuid,
    ice: &str,
    technician: &str,
    organization: &str,
    origin: &str,
) -> String {
    participant_shell(
        "Review request",
        true,
        view! {
            <div id="support" data-role="participant" data-session=id.to_string() data-control="0" data-mobile="1" data-ice=ice.to_string() data-state="authorizing">
                <h1 id="participant-heading" data-live="Screen sharing">"Review request"</h1>
                <p><strong>{technician.to_string()}</strong>" wants to see your screen."</p>
                <p class="muted">{organization.to_string()}" · "{origin.to_string()}</p>
                <p id="state" aria-live="polite">"Connecting…"</p>
                <p id="peer" hidden=true></p>
                <p id="error" class="flash bad" role="alert"></p>
                <div id="screen-permissions">
                    <p>"You choose what to share. View only, for up to 2 hours. No sound or control."</p>
                    <p>"Close private information first. Notifications may be visible and protected screens may look blank."</p>
                </div>
                <div id="decide" class="stack">
                    <button type="button" id="allow" disabled=true>"Share screen"</button>
                    <button type="button" id="decline" class="secondary">"Decline"</button>
                </div>
                <button type="button" id="end" class="bad" hidden=true>"Stop sharing"</button>
                <p id="phone-remaining" aria-live="off"></p>
                <div id="sas-box" class="sas" hidden=true>
                    <strong>"Security code "</strong><span id="sas" class="mono"></span>
                    <p>"Compare these six digits aloud. Stop immediately if they differ."</p>
                </div>
            </div>
        },
    )
}

pub fn computer_invite_on_phone(apple: bool) -> String {
    participant_shell(
        "Computer invitation",
        false,
        view! {
            <div class="phone-install">
                <p class="muted">"Phone support"</p>
                <h1>"This invitation is for a computer"</h1>
                <p>"Nothing was shared. Open the link or enter the code on the computer you want to show."</p>
                <h2>"Need help with this phone?"</h2>
                <p>{if apple {
                    "Ask for a new invitation from Help someone. Open the new invitation in Safari."
                } else {
                    "Ask the person helping you to send a new invitation from Help someone. Open it in the support app."
                }}</p>
            </div>
        },
    )
}

pub fn support_entry_page(error: Option<String>) -> String {
    let err = error.map(|e| view! { <p class="flash bad" role="alert">{e}</p> });
    participant_shell(
        "Get help",
        false,
        view! {
            <h1>"Get help from your technician"</h1>
            <p>"Enter the 9-digit code your technician gave you. You will see who is asking and what they are asking for before anything is shared."</p>
            {err}
            <form method="post" action="/s" class="stack">
                <label>"Code"<input type="text" name="code" inputmode="numeric" autocomplete="off" maxlength="15" required=true autofocus=true placeholder="123 456 789"/></label>
                <button type="submit">"Continue"</button>
            </form>
        },
    )
}

/// Opening an invitation link does not spend it: the person confirms first, so a link that
/// is merely previewed or prefetched stays usable, and nothing binds a browser without a click.
pub fn support_link_page(invite: &str) -> String {
    let action = format!("/s/{invite}");
    participant_shell(
        "Get help",
        false,
        view! {
            <h1>"Get help from your technician"</h1>
            <p>"You were sent a link to share your screen with a technician. Continue to see who is asking and what they are asking for. Nothing is shared until you choose to."</p>
            <form method="post" action=action class="stack">
                <button type="submit">"Continue"</button>
            </form>
            <p class="muted">"The link works once, in one browser."</p>
        },
    )
}

pub fn support_consent_page(v: SupportConsentView, ice_servers: &str) -> String {
    let caps = v
        .capabilities
        .into_iter()
        .map(|c| view! { <li>{c}</li> })
        .collect_view();
    // A control request says so in the heading: it is not a screen-sharing request.
    let heading = if v.control {
        format!("{} wants to see and control your screen", v.technician_name)
    } else {
        format!("{} wants to see your screen", v.technician_name)
    };
    let who = format!(
        "Requested by {} ({}), as known to {}.",
        v.technician_name, v.technician_email, v.server_host
    );
    let deciding = v.state == "authorizing";
    let live_heading = format!("Support with {}", v.technician_name);
    let page_heading = if deciding {
        heading
    } else {
        live_heading.clone()
    };
    let awaiting = v.state == "awaiting_helper";
    let allow_label = if v.control {
        "Allow, and get the flyw8t helper"
    } else {
        "Allow, and choose what to share"
    };
    let cannot = if v.control {
        view! {
            <ul>
                <li>"Do anything before you also allow it in the helper\u{2019}s own window."</li>
                <li>"Reach administrator (UAC) prompts or the sign-in screen."</li>
                <li>"Keep access after you press Stop, end the session, or close the helper."</li>
            </ul>
        }
        .into_any()
    } else {
        view! {
            <ul>
                <li>"Move your mouse, type, or click anything."</li>
                <li>"See anything you do not choose in the next step."</li>
                <li>"Keep access after you end the session or close this page."</li>
            </ul>
        }
        .into_any()
    };
    let control = if v.control { "1" } else { "0" };
    let (state, label) = if v.state == "connected" {
        ("checking", "Checking connection…")
    } else {
        (v.state, v.state_label)
    };
    participant_shell(
        if v.control {
            "Remote control request"
        } else {
            "Screen sharing request"
        },
        true,
        view! {
            <div id="support" data-role="participant" data-session=v.session_id.to_string() data-ice=ice_servers.to_string() data-state=state data-control=control>
                <h1 id="participant-heading" data-live=live_heading>{page_heading}</h1>
                <p>{who}</p>
                // Live status and the way out come first, so ending is always one tap away.
                <div class="live">
                    <p class="lead" id="state" aria-live="polite">{label}</p>
                    <p class="muted" id="peer" aria-live="polite" hidden=true></p>
                    <p class="flash bad" id="error" aria-live="assertive"></p>
                    <button type="button" id="end" class="bad" hidden=true>"Stop sharing and end the session"</button>
                    <section id="screenshot-panel" aria-labelledby="screenshot-title" hidden=true>
                        <h2 id="screenshot-title" aria-live="polite">"Allow screenshots?"</h2>
                        <p class="screenshot-client">"AI client · "<strong id="screenshot-recipient"></strong></p>
                        <p id="screenshot-description"></p>
                        <div class="screenshot-actions">
                            <button type="button" id="screenshot-allow">"Allow screenshots"</button>
                            <button type="button" id="screenshot-decline" class="secondary">"Decline"</button>
                            <button type="button" id="screenshot-revoke" class="secondary" hidden=true>"Turn off screenshots"</button>
                        </div>
                    </section>
                    <div id="sas-box" class="sas" hidden=true>
                        <strong>"Security code: "</strong><span id="sas" class="mono"></span>
                        <p class="muted">"Your technician should read you the same code. If it is different, end the session."</p>
                    </div>
                    <div id="helper-box" class="card" hidden=!awaiting>
                        <p><strong>"Next: run the flyw8t helper."</strong>" It opens a window that asks you once more, shows who is asking and a security code, and has a Stop button. It installs nothing."</p>
                        // The link carries no secret (the token is minted by the download), so it is
                        // here from the start: a reloaded page can still get the helper.
                        <p><a id="helper-link" class="button" href="/s/helper/download">"Download the helper"</a></p>
                        <p class="muted" id="helper-note">"The download works for two minutes. If it expires, decline and ask for a new session."</p>
                        <button type="button" id="cancel-helper" class="bad">"Cancel"</button>
                    </div>
                </div>
                <div id="screen-permissions" hidden=!deciding>
                    <h2>"If you allow, they can"</h2>
                    <ul>{caps}</ul>
                    <h2>"They cannot"</h2>
                    {cannot}
                </div>
                <div id="decide" class="stack" hidden=!deciding>
                    <button type="button" id="allow">{allow_label}</button>
                    <button type="button" id="decline" class="bad">"Decline"</button>
                </div>
                <noscript><p class="flash bad">"This page needs JavaScript in this browser."</p></noscript>
            </div>
        },
    )
}

// ---------------------------------------------------------------------------------------
// Two-step verification

/// A QR code as one SVG path built from the module matrix: markup, not a script or an image
/// resource, so it passes the console's `default-src 'none'` policy.
fn qr_svg(data: &str, label: &'static str) -> impl IntoView {
    let Ok(code) = qrcode::QrCode::new(data.as_bytes()) else {
        return view! { <p class="muted">"QR code unavailable. Use manual entry."</p> }.into_any();
    };
    let width = code.width();
    let quiet = 4;
    let mut d = String::new();
    for (i, c) in code.to_colors().into_iter().enumerate() {
        if c == qrcode::Color::Dark {
            d.push_str(&format!(
                "M{} {}h1v1h-1z",
                i % width + quiet,
                i / width + quiet
            ));
        }
    }
    let size = width + 2 * quiet;
    let view_box = format!("0 0 {size} {size}");
    view! {
        <svg class="qr" viewBox=view_box role="img" aria-label=label shape-rendering="crispEdges">
            <rect width="100%" height="100%" fill="#fff"/>
            <path d=d fill="#000"/>
        </svg>
    }
    .into_any()
}

/// A standalone card page, like sign-in, for steps before the console is reachable.
fn card_page(title: &str, body: impl IntoView + 'static) -> String {
    render(view! {
        <html lang="en">
            {head(format!("{title} · flyw8t"), None, None)}
            <body class="login">
                <main class="card narrow">{body}</main>
            </body>
        </html>
    })
}

/// The second sign-in step: a code from the authenticator app, or a recovery code.
pub fn mfa_challenge_page(csrf: String, error: Option<String>) -> String {
    let err = error.map(|e| view! { <p class="flash bad" role="alert">{e}</p> });
    card_page(
        "Two-step verification",
        view! {
            <h1>"Two-step verification"</h1>
            <p class="muted">"Enter the 6-digit code from your authenticator app."</p>
            {err}
            <form method="post" action="/login/mfa" class="stack">
                <input type="hidden" name="csrf" value=csrf/>
                <label>"Code"<input type="text" name="code" inputmode="numeric" autocomplete="one-time-code" required=true autofocus=true maxlength="24" spellcheck="false"/></label>
                <button type="submit">"Verify"</button>
            </form>
            <p class="muted">"Lost your device? Enter one of your recovery codes in the same box instead. Each works once."</p>
            <p><a href="/login">"Sign in as someone else"</a></p>
        },
    )
}

pub fn mfa_setup_page(v: MfaSetupView) -> String {
    let intro = if v.forced {
        "This server requires two-step verification. Set it up now to continue."
    } else {
        "Add a second step to signing in."
    };
    let err = v
        .error
        .map(|e| view! { <p class="flash bad" role="alert">{e}</p> });
    let cancel = (!v.forced).then(|| view! { <p><a href="/account">"Cancel"</a></p> });
    card_page(
        "Set up two-step verification",
        view! {
            <h1>"Set up two-step verification"</h1>
            <p class="muted">{intro}</p>
            {err}
            <ol class="steps">
                <li>"Scan this with an authenticator app (for example Aegis, 2FAS, Google Authenticator or a password manager)."</li>
            </ol>
            {qr_svg(&v.otpauth_uri, "QR code for your authenticator app")}
            <p class="muted">"Can't scan? Enter this key for "<strong>{v.email}</strong>" (time-based, 6 digits, 30 seconds):"</p>
            <pre class="output secret" id="totp-key">{v.secret}</pre>
            <ol class="steps" start="2">
                <li>"Enter the code the app shows to confirm it works."</li>
            </ol>
            <form method="post" action="/account/mfa" class="stack">
                <input type="hidden" name="csrf" value=v.csrf/>
                <label>"Code"<input type="text" name="code" inputmode="numeric" autocomplete="one-time-code" required=true autofocus=true maxlength="12" spellcheck="false"/></label>
                <button type="submit">"Turn on"</button>
            </form>
            {cancel}
        },
    )
}

/// Shown once, straight after the codes are made. Only their hashes are stored.
pub fn recovery_codes_page(codes: Vec<String>, continue_href: &str) -> String {
    let list = codes.join("\n");
    let href = continue_href.to_string();
    card_page(
        "Recovery codes",
        view! {
            <h1>"Save your recovery codes"</h1>
            <section class="reveal" role="alert">
                <p><strong>"These are shown once."</strong>" Each one signs you in a single time if you lose your authenticator. Keep them somewhere safe, apart from your password."</p>
                <pre class="output secret" id="recovery-codes">{list}</pre>
            </section>
            <p><a class="button" href=href>"I've saved them, continue"</a></p>
        },
    )
}

pub fn account_page(ctx: &PageCtx, a: AccountView) -> String {
    let now = ctx.now;
    let csrf = ctx.csrf.clone();
    let mfa = match a.mfa_enabled_at {
        Some(at) => {
            let disable = (!a.require_mfa).then(|| {
                view! {
                    <form method="post" action="/account/mfa/disable" class="inline-form card">
                        <input type="hidden" name="csrf" value=csrf.clone()/>
                        <label>"Current code"<input type="text" name="code" inputmode="numeric" autocomplete="one-time-code" required=true maxlength="12"/></label>
                        <button type="submit" class="bad">"Turn off two-step verification"</button>
                    </form>
                }
            });
            let required = a.require_mfa.then(|| view! {
                <p class="muted">"This server requires two-step verification, so it cannot be turned off here. If you lose your authenticator and your recovery codes, an administrator can reset it."</p>
            });
            view! {
                <p><span class="badge good">"On"</span>" since "{time_cell(now, at)}". "{format!("{} unused recovery codes.", a.recovery_remaining)}</p>
                <form method="post" action="/account/mfa/recovery-codes" class="inline-form card">
                    <input type="hidden" name="csrf" value=csrf.clone()/>
                    <label>"Current code"<input type="text" name="code" inputmode="numeric" autocomplete="one-time-code" required=true maxlength="12"/></label>
                    <button type="submit">"Replace recovery codes"</button>
                </form>
                {disable}
                {required}
            }
            .into_any()
        }
        None => view! {
            <p><span class="badge bad">"Off"</span>" Anyone with your password can sign in as you."</p>
            <p><a class="button" href="/account/mfa">"Set up two-step verification"</a></p>
        }
        .into_any(),
    };
    let sudo = a.sudo_until.map(|t| {
        view! {
            <p><span class="badge good">"Sudo mode"</span>" until "{fmt::timestamp(t)}"."</p>
        }
    });
    let passkey_rows = a
        .passkeys
        .into_iter()
        .map(|k| {
            let url = format!("/account/passkeys/{}/remove", k.id);
            let signer = format!("/account/passkeys/{}/signer.json", k.id);
            let used = match k.last_used_at {
                Some(t) => time_cell(now, t).into_any(),
                None => view! { <span class="muted">"never"</span> }.into_any(),
            };
            view! {
                <tr>
                    <td data-label="Name">{k.name}</td>
                    <td data-label="Added">{time_cell(now, k.created_at)}</td>
                    <td data-label="Last used">{used}</td>
                    <td>
                        {ctx.can_view_scripts.then(|| view! { <a href=signer>"Download public signer file"</a> })}
                        <form method="post" action=url class="inline-form">
                            <input type="hidden" name="csrf" value=csrf.clone()/>
                            <button type="submit" class="link">"Remove"</button>
                        </form>
                    </td>
                </tr>
            }
        })
        .collect::<Vec<_>>();
    let passkeys = if passkey_rows.is_empty() {
        view! {
            <p><span class="badge neutral">"None"</span>" Changes that widen what can run (custom field definitions, users, API tokens) need one."</p>
            <p><a class="button" href="/account/passkeys/new">"Add a passkey"</a></p>
        }
        .into_any()
    } else {
        view! {
            <table class="list">
                <thead><tr><th>"Name"</th><th>"Added"</th><th>"Last used"</th><th></th></tr></thead>
                <tbody>{passkey_rows}</tbody>
            </table>
            {sudo}
            <p><a href="/account/passkeys/new">"Add another"</a>" · "<a href="/sudo?next=/account">"Confirm now (sudo mode)"</a></p>
        }
        .into_any()
    };
    let others = a.sessions.iter().filter(|s| !s.current).count();
    let session_rows = a
        .sessions
        .into_iter()
        .map(|s| {
            let url = format!("/account/sessions/{}/revoke", s.id);
            let label = if s.current { "Sign out" } else { "Sign out that session" };
            let state = match (s.current, s.partial) {
                (true, _) => view! { <span class="badge good">"This browser"</span> }.into_any(),
                (false, true) => view! { <span class="badge bad" title="The password was accepted and the second step has not been finished. If this was not you, change your password.">"Password only"</span> }.into_any(),
                (false, false) => view! { <span class="badge neutral">"Signed in"</span> }.into_any(),
            };
            view! {
                <tr>
                    <td data-label="Browser" title=s.user_agent.clone()>{browser_summary(&s.user_agent)}" "{state}</td>
                    <td data-label="Address" class="mono">{s.client_ip}</td>
                    <td data-label="Signed in">{time_cell(now, s.created_at)}</td>
                    <td data-label="Last active">{time_cell(now, s.last_seen_at)}</td>
                    <td>
                        <form method="post" action=url class="inline-form">
                            <input type="hidden" name="csrf" value=csrf.clone()/>
                            <button type="submit" class="link">{label}</button>
                        </form>
                    </td>
                </tr>
            }
        })
        .collect::<Vec<_>>();
    let revoke_others = (others > 0).then(|| {
        view! {
            <form method="post" action="/account/sessions/revoke-others" class="inline-form">
                <input type="hidden" name="csrf" value=csrf.clone()/>
                <button type="submit" class="bad">"Sign out everywhere else"</button>
            </form>
        }
    });
    let password = (!a.directory)
        .then(|| crate::admin::password_card(ctx, a.password_temporary, a.password_changed_at));
    let mfa = if a.directory {
        view!{<p>"Sign-in and MFA are managed by your organization. Your local passkey confirms sudo mode."</p>}.into_any()
    } else {
        mfa
    };
    let body = view! {
        <h1>"Your account"</h1>
        <dl class="facts">
            <dt>"Name"</dt><dd>{a.display_name}</dd>
            <dt>"Email"</dt><dd>{a.email}</dd>
            <dt>"Role"</dt><dd>{ctx.role}</dd>
        </dl>
        <section>
            <h2>"Two-step verification"</h2>
            {mfa}
        </section>
        <section id="passkeys">
            <h2>"Passkeys and security keys"</h2>
            {passkeys}
        </section>
        {password}
        <section>
            <h2>"Where you are signed in"</h2>
            <p class="muted">{if a.directory {"Browsers holding a session of yours. Sign out any you do not recognize, then review your organization sign-in security."} else {"Browsers holding a session of yours. One you do not recognise means someone has your password: sign it out, then change your password."}}</p>
            <table class="list">
                <thead><tr><th>"Browser"</th><th>"Address"</th><th>"Signed in"</th><th>"Last active"</th><th></th></tr></thead>
                <tbody>{session_rows}</tbody>
            </table>
            {revoke_others}
        </section>
    };
    shell("Your account", ctx, Nav::Account, None, body)
}

/// A short name for a user agent ("Edge on Windows"); the full string is shown on hover.
pub fn browser_summary(ua: &str) -> String {
    let browser = [
        ("Edg/", "Edge"),
        ("OPR/", "Opera"),
        ("Firefox/", "Firefox"),
        ("Chrome/", "Chrome"),
        ("Safari/", "Safari"),
    ]
    .iter()
    .find(|(k, _)| ua.contains(k))
    .map(|(_, v)| *v);
    let os = [
        ("Windows", "Windows"),
        ("iPhone", "iPhone"),
        ("iPad", "iPad"),
        ("Android", "Android"),
        ("Mac OS X", "macOS"),
        ("CrOS", "ChromeOS"),
        ("Linux", "Linux"),
    ]
    .iter()
    .find(|(k, _)| ua.contains(k))
    .map(|(_, v)| *v);
    match (browser, os) {
        (Some(b), Some(o)) => format!("{b} on {o}"),
        (Some(b), None) => b.to_string(),
        (None, Some(o)) => format!("A browser on {o}"),
        (None, None) if ua.is_empty() => "Unknown browser".to_string(),
        (None, None) => ua.chars().take(40).collect(),
    }
}

/// A WebAuthn ceremony as a form: `/static/passkey.js` runs it when the form is submitted, fills the hidden fields and
/// posts. The button starts disabled and the script enables it once it is ready, so a click
/// before the script has loaded cannot post the form with its ceremony fields empty. `fields` are the visible inputs that go with it.
fn ceremony_form(
    c: WebAuthnCeremony,
    csrf: String,
    fields: impl IntoView + 'static,
    button: &'static str,
) -> impl IntoView {
    let err = c
        .error
        .map(|e| view! { <p class="flash bad" role="alert">{e}</p> });
    let hidden = [
        "client_data_json",
        "attestation_object",
        "credential_id",
        "authenticator_data",
        "signature",
    ]
    .map(|n| view! { <input type="hidden" name=n value=""/> });
    view! {
        {err}
        <form method="post" action=c.action id="webauthn" class="stack" data-options=c.options>
            <input type="hidden" name="csrf" value=csrf/>
            {fields}
            {hidden}
            <button type="submit" disabled=true>{button}</button>
            <p id="webauthn-status" class="muted" role="status"></p>
        </form>
        <noscript><p class="flash bad">"Passkeys need JavaScript in this browser."</p></noscript>
    }
}

/// Registering a passkey or security key.
pub fn passkey_new_page(ctx: &PageCtx, v: PasskeyNewView) -> String {
    let password = v.needs_password.then(|| view! {
        <p class="muted">"Your first passkey needs your password, so that someone holding only your signed-in browser cannot add one."</p>
        <label>"Password"<input type="password" name="password" autocomplete="current-password" required=true/></label>
    });
    let code = v.needs_code.then(|| view! {
        <label>"Current code"<input type="text" name="code" inputmode="numeric" autocomplete="one-time-code" required=true maxlength="12"/></label>
    });
    let fields = view! {
        <label>"Name"<input type="text" name="name" required=true maxlength="100" placeholder="YubiKey on my keyring"/></label>
        {password}
        {code}
    };
    let body = view! {
        <h1>"Add a passkey"</h1>
        <p class="muted">"A passkey or security key confirms changes that widen what can run (sudo mode). A passkey listed in Script trust can also approve eligible C0 and C1 revisions. Use a key that verifies you with a PIN, fingerprint, or device unlock."</p>
        {ceremony_form(v.ceremony, ctx.csrf.clone(), fields, "Add passkey")}
        <p><a href="/account">"Cancel"</a></p>
    };
    shell_with(
        "Add a passkey",
        ctx,
        Nav::Account,
        None,
        Some("/static/passkey.js"),
        body,
    )
}

/// Sudo mode: confirm a passkey before a change that widens what can run.
pub fn sudo_page(ctx: &PageCtx, v: SudoView) -> String {
    let next = v.next.clone();
    let desktop = next.starts_with("/devices/") && next.ends_with("#desktop-resume");
    let back = if desktop {
        next.trim_end_matches("#desktop-resume").to_owned()
    } else {
        next.clone()
    };
    let inner = match v.ceremony {
        Some(c) => {
            let fields = view! { <input type="hidden" name="next" value=next/> };
            let message = if desktop {
                format!("Confirm with your passkey to continue your desktop request. Your confirmation lasts {} minutes.", v.minutes)
            } else {
                format!("Changes to custom field definitions, users, API tokens and two-step verification need a fresh confirmation with your passkey. It lasts {} minutes; then come back and make the change.", v.minutes)
            };
            view! {
                <p class="muted">{message}</p>
                {ceremony_form(c, ctx.csrf.clone(), fields, "Confirm with passkey")}
            }
            .into_any()
        }
        None => view! {
            <p>"This change needs a passkey or security key, and you have not added one yet."</p>
            <p><a class="button" href="/account/passkeys/new">"Add a passkey"</a></p>
        }
        .into_any(),
    };
    let body = view! {
        <h1>"Confirm it is you"</h1>
        {inner}
        <p><a href=back>{if desktop { "Cancel desktop request" } else { "Back" }}</a></p>
    };
    shell_with(
        "Confirm it is you",
        ctx,
        Nav::Account,
        None,
        Some("/static/passkey.js"),
        body,
    )
}

fn sessions_cell(u: &UserRow, csrf: &str) -> impl IntoView {
    if u.sessions == 0 {
        return view! { <span class="muted">"none"</span> }.into_any();
    }
    let url = format!("/admin/users/{}/sign-out", u.id);
    view! {
        {u.sessions.to_string()}
        <form method="post" action=url class="inline-form">
            <input type="hidden" name="csrf" value=csrf.to_string()/>
            <button type="submit" class="link" title="Ends every session of theirs and the support sessions they started">"Sign out everywhere"</button>
        </form>
    }
    .into_any()
}

fn mfa_cell(u: &UserRow, csrf: &str) -> impl IntoView {
    if !u.mfa && u.passkeys == 0 {
        return view! { <span class="badge neutral">"Not set up"</span> }.into_any();
    }
    let keys = (u.passkeys > 0).then(|| {
        let n = if u.passkeys == 1 {
            "1 passkey".to_string()
        } else {
            format!("{} passkeys", u.passkeys)
        };
        view! { " "<span class="badge good">{n}</span> }
    });
    let code = if u.mfa {
        view! { <span class="badge good">"On"</span> }.into_any()
    } else {
        view! { <span class="badge neutral">"No code"</span> }.into_any()
    };
    let url = format!("/admin/users/{}/mfa/reset", u.id);
    view! {
        {code}
        {keys}
        <form method="post" action=url class="inline-form">
            <input type="hidden" name="csrf" value=csrf.to_string()/>
            <button type="submit" class="link" title="Removes their authenticator, recovery codes and passkeys, and signs them out everywhere">"Reset"</button>
        </form>
    }
    .into_any()
}

// ---------------------------------------------------------------------------------------
// Script library (ADR-0014)

/// Largest file the editor loads (the server's limit on a script).
const MAX_SCRIPT_BYTES: usize = 256 * 1024;

fn script_scope(s: &ScriptView) -> impl IntoView {
    match &s.organization {
        Some(o) => {
            let href = format!("/organizations/{}", o.id);
            view! { <a href=href>{o.name.clone()}</a> }.into_any()
        }
        None => {
            view! { <span class="badge neutral">"global"</span>" every organization" }.into_any()
        }
    }
}

fn diff_table(rows: Vec<DiffRow>) -> impl IntoView {
    let body = rows
        .into_iter()
        .map(|r| match r {
            DiffRow::Same { old, new, text } => view! {
                <tr><td class="n">{old}</td><td class="n">{new}</td><td class="t" dir="ltr">{format!("  {}", display::sanitized(&text))}</td></tr>
            }
            .into_any(),
            DiffRow::Removed { old, text } => view! {
                <tr class="del"><td class="n">{old}</td><td class="n"></td><td class="t" dir="ltr">{format!("- {}", display::sanitized(&text))}</td></tr>
            }
            .into_any(),
            DiffRow::Added { new, text } => view! {
                <tr class="add"><td class="n"></td><td class="n">{new}</td><td class="t" dir="ltr">{format!("+ {}", display::sanitized(&text))}</td></tr>
            }
            .into_any(),
            DiffRow::Folded(n) => view! {
                <tr class="fold"><td colspan="3">{format!("⋯ {n} unchanged line{}", if n == 1 { "" } else { "s" })}</td></tr>
            }
            .into_any(),
        })
        .collect_view();
    view! { <table class="diff"><tbody>{body}</tbody></table> }
}

/// What the server's checks found, for a saved revision.
fn script_checks(
    r: &RevisionView,
    problems: &[ScriptProblem],
    missing: &[MissingRequired],
) -> impl IntoView {
    let source_problems = problems.iter().any(|p| p.section == "source");
    let syntax = match (&r.checker, &r.unchecked) {
        (Some(c), _) if !source_problems => format!("Syntax checked by {c}: no problems found."),
        (Some(c), _) => format!("Syntax checked by {c} when saved: see below."),
        (None, Some(why)) => why.clone(),
        (None, None) => "Not checked.".into(),
    };
    let tone = if r.checker.is_some() { "" } else { "flash bad" };
    let list = (!problems.is_empty()).then(|| {
        let items = problems
            .iter()
            .map(|p| {
                let place = match p.line {
                    Some(n) => format!(
                        "{}, line {n}: ",
                        if p.section == "source" {
                            "Script"
                        } else {
                            "Parameters"
                        }
                    ),
                    None => format!(
                        "{}: ",
                        if p.section == "source" {
                            "Script"
                        } else {
                            "Parameters"
                        }
                    ),
                };
                view! { <li><strong>{place}</strong>{p.message.clone()}</li> }
            })
            .collect_view();
        view! { <ul class="problems">{items}</ul> }
    });
    let missing_view = (!missing.is_empty()).then(|| {
        let items = missing
            .iter()
            .map(|m| {
                let text = if m.level == "global" {
                    format!("{} ({}): no global value or default", m.label, m.key)
                } else {
                    format!(
                        "{} ({}): {} {}(s) without a value",
                        m.label, m.key, m.total, m.level
                    )
                };
                view! { <li>{text}</li> }
            })
            .collect_view();
        view! {
            <p>"Required values this script reads are missing; it would not run there:"</p>
            <ul class="problems">{items}</ul>
        }
    });
    view! {
        <section class="card">
            <h2>"Checks"</h2>
            <p class=tone>{syntax}</p>
            {list}
            {missing_view}
            <p class="hint">"A clean check says nothing about what a script does."</p>
        </section>
    }
}

pub fn scripts_page(
    ctx: &PageCtx,
    rows: Vec<ScriptListRow>,
    orgs: Vec<OrgRef>,
    can_edit: bool,
) -> String {
    let now = ctx.now;
    let none = rows.is_empty();
    let body_rows = rows
        .into_iter()
        .map(|r| {
            let href = format!("/scripts/{}", r.id);
            let scope = match r.organization {
                Some(o) => view! { <span>{o}</span> }.into_any(),
                None => view! { <span class="badge neutral">"global"</span> }.into_any(),
            };
            let latest = match (r.latest, r.risk_class) {
                (Some(n), Some(risk)) => format!("revision {n} · {risk}"),
                _ => "no revision yet".into(),
            };
            let saved = match (r.updated_by, r.updated_at) {
                (Some(by), Some(at)) => {
                    view! { <span>{by}" · "<time datetime=fmt::iso(at)>{fmt::ago(now, at)}</time></span> }.into_any()
                }
                _ => view! { <span class="muted">"—"</span> }.into_any(),
            };
            view! {
                <tr>
                    <td data-label="Script"><a href=href><strong>{r.name}</strong></a></td>
                    <td data-label="Belongs to">{scope}</td>
                    <td data-label="Language">{r.language_label}</td>
                    <td data-label="Latest">{latest}</td>
                    <td data-label="Saved">{saved}</td>
                </tr>
            }
        })
        .collect_view();
    let create = can_edit.then(|| {
        let options = orgs
            .into_iter()
            .map(|o| view! { <option value=o.id.to_string()>{o.name}</option> })
            .collect_view();
        view! {
            <section class="card">
                <h2>"New script"</h2>
                <form method="post" action="/scripts" class="stack">
                    <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                    <label>"Name"<input type="text" name="name" required=true maxlength="100"/></label>
                    <label>"Belongs to"<select name="scope">
                        <option value="global">"Global: every organization"</option>
                        {options}
                    </select></label>
                    <label>"Language"<select name="language">
                        <option value="powershell">"PowerShell"</option>
                        <option value="bash">"Bash"</option>
                        <option value="python">"Python"</option>
                    </select></label>
                    <label>"Description (optional)"<textarea name="description" rows="2" maxlength="2000"></textarea></label>
                    <button type="submit">"Create script"</button>
                </form>
            </section>
        }
    });
    let body = view! {
        <h1>"Scripts"</h1>
        <p class="lead">"Save and approve PowerShell revisions, then choose a Windows device to run or schedule them."</p>
        {ctx.can_run_scripts.then(|| view! {
            <p><a class="button" href="/scripts/devices">"Run on a device"</a></p>
        })}
        {none.then(|| view! { <p class="empty">"No scripts yet."</p> })}
        <section hidden=none>
            <table class="list">
                <thead><tr><th scope="col">"Script"</th><th scope="col">"Belongs to"</th><th scope="col">"Language"</th><th scope="col">"Latest"</th><th scope="col">"Saved"</th></tr></thead>
                <tbody>{body_rows}</tbody>
            </table>
        </section>
        {create}
    };
    shell("Scripts", ctx, Nav::Scripts, None, body)
}

#[allow(clippy::too_many_arguments)]
pub fn script_page(
    ctx: &PageCtx,
    s: ScriptView,
    latest: Option<RevisionView>,
    problems: Vec<ScriptProblem>,
    missing: Vec<MissingRequired>,
    history: Vec<RevisionSummary>,
    draft: ScriptDraft,
    can_edit: bool,
) -> String {
    let now = ctx.now;
    let id = s.id;
    let facts = latest.as_ref().map(|r| {
        let download = format!("/scripts/{id}/revisions/{}/download", r.number);
        let view_href = format!("/scripts/{id}/revisions/{}", r.number);
        view! {
            <dl class="facts card">
                <dt>"Latest"</dt><dd><a href=view_href>{format!("Revision {}", r.number)}</a>" · "<a href=download>"download"</a></dd>
                <dt>"Risk class"</dt><dd>{r.risk_class.clone()}</dd>
                <dt>"Saved"</dt><dd>{r.author.clone()}" · "<time datetime=fmt::iso(r.created_at)>{fmt::timestamp(r.created_at)}</time></dd>
                <dt>"SHA-256"</dt><dd class="mono">{r.hash.clone()}</dd>
            </dl>
        }
    });
    let checks = latest
        .as_ref()
        .map(|r| script_checks(r, &problems, &missing));
    let editor = if can_edit {
        let action = format!("/scripts/{id}/revisions");
        let risks = [
            ("C0", "C0: read-only"),
            ("C1", "C1: bounded and reversible"),
            (
                "C2",
                "C2: consequential (each run will need a second approval)",
            ),
            ("C3", "C3: irreversible (interactive, one device at a time)"),
        ]
        .into_iter()
        .map(|(v, l)| view! { <option value=v selected=draft.risk_class == v>{l}</option> })
        .collect_view();
        let accept = format!(".{},.txt", s.extension);
        let save_label = format!("Save as revision {}", draft.base + 1);
        view! {
            <section class="card">
                <h2>{if draft.base == 0 { "First revision" } else { "Edit" }}</h2>
                <form method="post" action=action class="stack">
                    <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                    <input type="hidden" name="base" value=draft.base.to_string()/>
                    <label>{format!("Script ({})", s.language_label)}
                        <textarea id="source" name="source" class="code tall" rows="24" wrap="off" spellcheck="false" autocomplete="off" autocapitalize="off">{textarea_text(&draft.source)}</textarea>
                    </label>
                    <p class="hint">"Tab inserts a tab; Esc then Tab moves on. Values are never put into the text: read them as parameters."</p>
                    <div hidden=true>
                        <label>"Or load a file (review it before saving)"<input type="file" id="upload" accept=accept data-max=MAX_SCRIPT_BYTES.to_string()/></label>
                    </div>
                    <p id="upload-status" class="hint" aria-live="polite"></p>
                    <label>"Parameters"
                        <textarea name="parameters" class="code" rows="5" wrap="off" spellcheck="false" autocomplete="off" autocapitalize="off">{textarea_text(&draft.parameters)}</textarea>
                    </label>
                    <p class="hint">"One per line: "<span class="mono">"Share = {{org.backup_share}}"</span>", "<span class="mono">"Retries = \"3\""</span>", or "<span class="mono">"Reason = ask \"Why?\""</span>". Fields: global, org, device."</p>
                    <label>"Risk class"<select name="risk_class">{risks}</select></label>
                    <label>"What changed (optional)"<input type="text" name="note" maxlength="500" value=draft.note.clone()/></label>
                    <button type="submit">{save_label}</button>
                </form>
            </section>
        }
        .into_any()
    } else {
        match &latest {
            Some(r) => {
                let params = (!r.parameters.is_empty()).then(|| {
                    view! { <h2>"Parameters"</h2><pre class="code">{r.parameters.clone()}</pre> }
                });
                view! { <section class="card"><h2>"Script"</h2><pre class="code">{r.source.clone()}</pre>{params}</section> }
                    .into_any()
            }
            None => view! { <p class="empty">"No revision yet."</p> }.into_any(),
        }
    };
    let revisions = (!history.is_empty()).then(|| {
        let rows = history
            .into_iter()
            .map(|h| {
                let href = format!("/scripts/{id}/revisions/{}", h.number);
                let note = if h.note.is_empty() {
                    view! { <span class="muted">"—"</span> }.into_any()
                } else {
                    view! { <span>{h.note}</span> }.into_any()
                };
                view! {
                    <tr>
                        <td data-label="Revision"><a href=href>{h.number}</a></td>
                        <td data-label="Risk">{h.risk_class}</td>
                        <td data-label="What changed">{note}</td>
                        <td data-label="By">{h.author}</td>
                        <td data-label="When"><time datetime=fmt::iso(h.created_at)>{fmt::ago(now, h.created_at)}</time></td>
                        <td data-label="SHA-256" class="mono">{h.hash_prefix}</td>
                    </tr>
                }
            })
            .collect_view();
        view! {
            <section>
                <h2>"Revisions"</h2>
                <table class="list">
                    <thead><tr><th scope="col">"#"</th><th scope="col">"Risk"</th><th scope="col">"What changed"</th><th scope="col">"By"</th><th scope="col">"When"</th><th scope="col">"SHA-256"</th></tr></thead>
                    <tbody>{rows}</tbody>
                </table>
            </section>
        }
    });
    let description = (!s.description.is_empty())
        .then(|| view! { <p class="muted notes">{s.description.clone()}</p> });
    let title = s.name.clone();
    let body = view! {
        <p class="crumbs"><a href="/scripts">"Scripts"</a>" / "</p>
        <h1>{title.clone()}</h1>
        <p>{s.language_label}" · "{script_scope(&s)}</p>
        {description}
        {facts}
        {checks}
        {editor}
        {revisions}
    };
    shell_with(
        &title,
        ctx,
        Nav::Scripts,
        None,
        can_edit.then_some("/static/editor.js"),
        body,
    )
}

/// One revision in full, and what changed since the one before.
#[allow(clippy::too_many_arguments)]
pub fn script_revision_page(
    ctx: &PageCtx,
    s: ScriptView,
    r: RevisionView,
    problems: Vec<ScriptProblem>,
    missing: Vec<MissingRequired>,
    changes: Option<RevisionChanges>,
    approvals: ApprovalsView,
    can_edit: bool,
) -> String {
    let id = s.id;
    let n = r.number;
    let browser_eligible =
        can_edit && approvals.trusted && matches!(r.risk_class.as_str(), "C0" | "C1");
    let browser_ready = browser_eligible
        && matches!(&approvals.browser, Some(BrowserApprovalStep::Ready(a)) if !a.credentials.is_empty());
    let approvals_view = approvals_card(ctx, id, n, approvals, can_edit, browser_eligible);
    let unchanged = |rows: &[DiffRow]| rows.iter().all(|d| matches!(d, DiffRow::Folded(_)));
    let changes_view = changes.map(|c| {
        let (source, params) = (c.source, c.parameters);
        let risk = c.risk_from.map(|old| view! { <p><strong>{format!("Risk class: {old} → {}", r.risk_class)}</strong></p> });
        let section = |label: &'static str, rows: Option<Vec<DiffRow>>| match rows {
            None => view! { <p>{format!("{label}: too large to compare here; download both revisions.")}</p> }.into_any(),
            Some(rows) if unchanged(&rows) => view! { <p class="muted">{format!("{label}: unchanged.")}</p> }.into_any(),
            Some(rows) => view! { <h3>{label}</h3>{diff_table(rows)} }.into_any(),
        };
        view! {
            <section class="card">
                <h2>{format!("Changes from revision {}", n - 1)}</h2>
                {risk}
                {section("Script", source)}
                {section("Parameters", params)}
            </section>
        }
    });
    let checks = script_checks(&r, &problems, &missing);
    let download = format!("/scripts/{id}/revisions/{n}/download");
    let script_href = format!("/scripts/{id}");
    let edit_copy = can_edit.then(|| view! {
        <a href=format!("/scripts/{id}/revisions/{n}/edit#source")>"Edit a copy of this revision"</a>
    });
    let note =
        (!r.note.is_empty()).then(|| view! { <dt>"What changed"</dt><dd>{r.note.clone()}</dd> });
    let source = display::block(&r.source);
    let params = if r.parameters.is_empty() {
        view! { <p class="muted">"No parameters."</p> }.into_any()
    } else {
        view! { <pre class="code" dir="ltr">{display::block(&r.parameters)}</pre> }.into_any()
    };
    let title = format!("{}: revision {n}", s.name);
    let body = view! {
        <p class="crumbs"><a href="/scripts">"Scripts"</a>" / "<a href=script_href>{s.name.clone()}</a>" / "</p>
        <h1>{title.clone()}</h1>
        <p>{s.language_label}" · "{script_scope(&s)}</p>
        {edit_copy}
        <dl class="facts card">
            <dt>"Risk class"</dt><dd>{r.risk_class.clone()}</dd>
            <dt>"Saved"</dt><dd>{r.author.clone()}" · "<time datetime=fmt::iso(r.created_at)>{fmt::timestamp(r.created_at)}</time></dd>
            {note}
            <dt>"SHA-256"</dt><dd class="mono">{r.hash.clone()}</dd>
            <dt>"File"</dt><dd><a href=download>"Download"</a></dd>
        </dl>
        {checks}
        {changes_view}
        <section class="card">
            <h2>"Script"</h2>
            <p class="muted small">"Review the full source and parameter declarations. Backslashes and invisible characters use escapes such as "<code>"\\t"</code>" or "<code>"\\u{202e}"</code>"."</p>
            <pre class="code" dir="ltr">{source}</pre>
            <h2>"Parameters"</h2>
            {params}
        </section>
        {approvals_view}
    };
    shell_with(
        &title,
        ctx,
        Nav::Scripts,
        None,
        browser_ready.then_some("/static/passkey.js"),
        body,
    )
}

/// A committed same-origin document lets the following user navigation send Strict cookies.
pub fn passkey_reauth_page() -> String {
    card_page(
        "Confirm your sign-in",
        view! {
            <h1>"Confirm your sign-in to add a passkey"</h1>
            <p>"Your organization sign-in must be less than five minutes old."</p>
            <a class="button" href="/login/oidc?resume=passkey">"Sign in and continue"</a>
        },
    )
}

pub fn oidc_return_page(href: String, label: &'static str, missing_freshness: bool) -> String {
    card_page(
        "Sign-in complete",
        view! {<h1>"Sign-in complete"</h1><p>"Your organization has signed you in."</p>
        {missing_freshness.then(|| view! { <p class="flash bad">"Your identity provider did not confirm a recent authentication. Ask your administrator to check the auth_time claim."</p> })}
        <p><a class="button" href=href>{label}</a></p>},
    )
}

fn browser_approval_form(
    ctx: &PageCtx,
    id: uuid::Uuid,
    revision: i32,
    approval: BrowserApproval,
) -> impl IntoView {
    let credentials = approval
        .credentials
        .into_iter()
        .map(|(key, name)| view! { <option value=key.to_string()>{display::sanitized(&name)}</option> })
        .collect_view();
    view! {
        <form method="post" action=format!("/scripts/{id}/revisions/{revision}/approvals/passkey")
              id="webauthn" class="stack" data-options=approval.options>
            <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
            <input type="hidden" name="approved_at" value=approval.approved_at.to_string()/>
            <input type="hidden" name="client_data_json" value=""/>
            <input type="hidden" name="credential_id" value=""/>
            <input type="hidden" name="authenticator_data" value=""/>
            <input type="hidden" name="signature" value=""/>
            <label>"Passkey"<select name="passkey_id" required>{credentials}</select></label>
            <p class="muted small">"Approval statement hash "<code id="webauthn-statement-hash"></code></p>
            <button type="submit" disabled=true>"Approve with passkey"</button>
            <p id="webauthn-status" class="muted" role="status"></p>
        </form>
        <noscript><p class="flash bad">"Passkeys need JavaScript in this browser."</p></noscript>
    }
}

fn approvals_card(
    ctx: &PageCtx,
    id: uuid::Uuid,
    n: i32,
    a: ApprovalsView,
    can_edit: bool,
    browser_eligible: bool,
) -> impl IntoView {
    let request = format!("/scripts/{id}/revisions/{n}/approval-request.json");
    let action = format!("/scripts/{id}/revisions/{n}/approvals");
    let valid = a.rows.iter().any(|row| row.valid);
    let has_rows = !a.rows.is_empty();
    let rows = a
        .rows
        .into_iter()
        .map(|r| {
            let state = if r.valid { "valid" } else { "no longer valid" };
            view! {
                <tr>
                    <td>{r.person}</td>
                    <td class="mono">{r.key_id}</td>
                    <td><time datetime=fmt::iso(r.approved_at)>{fmt::timestamp(r.approved_at)}</time></td>
                    <td>{state}</td>
                </tr>
            }
        })
        .collect_view();
    let browser = a
        .browser
        .filter(|step| browser_eligible && !matches!(step, BrowserApprovalStep::Ready(a) if a.credentials.is_empty()))
        .map(|step| match step {
            BrowserApprovalStep::Ready(approval) => browser_approval_form(ctx, id, n, approval).into_any(),
            BrowserApprovalStep::RegisterPasskey => view! {
                <p><a href="/account/passkeys/new">"Register a passkey"</a>" and ask a Script trust administrator to add it as a signer for this revision’s scope and risk class."</p>
            }.into_any(),
            BrowserApprovalStep::AskTrustAdmin => view! {
                <p>"Download the public signer file from "<a href="/account#passkeys">"your passkeys"</a>" and ask a Script trust administrator to add it for this revision’s scope and risk class."</p>
            }.into_any(),
            BrowserApprovalStep::ConfirmSudo => view! {
                <p><a href=format!("/sudo?next=/scripts/{id}/revisions/{n}")>"Confirm your identity for sudo mode"</a>" to return here and sign this revision."</p>
            }.into_any(),
        });
    let body = if a.trusted {
        view! {
            {(!valid).then(|| view! { <p>"This revision needs a current approval before it can run."</p> })}
            {valid.then(|| view! { <p>"This revision has a current approval. A device needs its own verified trust pin before it can run scripts."</p> })}
            {has_rows.then(|| view! {
            <table class="list">
                <thead><tr><th>"Approved by"</th><th>"Key"</th><th>"When"</th><th>"State"</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
            })}
            {browser}
            {can_edit.then(|| view! {
                <details>
                    <summary>"Approve with an offline signing key"</summary>
                    <p>"Download the "<a href=request>"approval request"</a>" and this revision’s source. Review the source on your signing workstation and sign the request with the key listed for you."</p>
                    <p><code>"flyw8t-sign approve --key signer.key --request approval-request.json --source reviewed.ps1 --out approval.json"</code></p>
                    <form method="post" action=action>
                        <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                        <label>"Signed approval"<textarea name="approval" rows="6" maxlength="65536" required></textarea></label>
                        <button type="submit">"Store approval"</button>
                    </form>
                </details>
            })}
        }
        .into_any()
    } else {
        view! {
            <p>"No trust list yet. An administrator must set up script trust before anyone can approve revisions."</p>
            {ctx.is_admin.then(|| view! { <p><a href="/admin/trust">"Set up script trust"</a></p> })}
        }.into_any()
    };
    view! {
        <section class="card">
            <h2>"Approvals"</h2>
            <p class="muted">"The agent independently verifies approvals before running this revision."</p>
            {body}
        </section>
    }
}

pub fn script_device_picker_page(
    ctx: &PageCtx,
    search: String,
    devices: Vec<ScriptTarget>,
    limited: bool,
) -> String {
    let empty = devices.is_empty();
    let empty_message = if search.is_empty() {
        "No enrolled Windows devices are available. Open Devices to check enrollment."
    } else {
        "No enrolled Windows devices match your search."
    };
    let rows = devices
        .into_iter()
        .map(|device| {
            let action = format!("/devices/{}/scripts", device.id);
            let site = device.site.map(|s| format!(" / {s}"));
            let connection = if device.connected {
                view! { <span class="badge good">"Connected"</span> }.into_any()
            } else {
                view! { <span class="badge neutral">"Offline"</span> }.into_any()
            };
            view! {
                <tr>
                    <td data-label="Device"><a href=action><strong>{device.name}</strong></a></td>
                    <td data-label="Organization">{device.organization}{site}</td>
                    <td data-label="Connection">{connection}</td>
                </tr>
            }
        })
        .collect_view();
    let body = view! {
        <p class="crumbs"><a href="/scripts">"Scripts"</a></p>
        <h1>"Choose a device"</h1>
        <form method="get" action="/scripts/devices" class="filters">
            <label class="search-field">"Search devices"<input type="search" name="q" value=search maxlength="100"/></label>
            <button type="submit">"Search"</button>
        </form>
        {empty.then(|| view! {
            <p class="empty">{empty_message}</p>
            <p><a href="/devices">"View devices"</a></p>
        })}
        {limited.then(|| view! {
            <p class="muted">"Search by device, organization or site to narrow the results."</p>
        })}
        {(!empty).then(|| view! {
            <table class="list">
                <thead><tr><th scope="col">"Device"</th><th scope="col">"Organization"</th><th scope="col">"Connection"</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
        })}
    };
    shell("Choose a device", ctx, Nav::Scripts, None, body)
}

/// Choosing an approved script to run on a device (ADR-0015 build step 4).
pub fn run_script_page(
    ctx: &PageCtx,
    device: uuid::Uuid,
    hostname: &str,
    device_key: &str,
    options: Vec<RunOption>,
) -> String {
    let empty = options.is_empty();
    let action = format!("/devices/{device}/scripts");
    let back = format!("/devices/{device}");
    let forms = options
        .into_iter()
        .map(|o| {
            let asks = o
                .asks
                .into_iter()
                .map(|(name, prompt)| {
                    let label = prompt.unwrap_or_else(|| name.clone());
                    view! { <label>{label}<input type="text" name=format!("v_{name}") maxlength="4096"/></label> }
                })
                .collect_view();
            let schedule = (matches!(o.risk.as_str(), "C0" | "C1") && o.blocked.is_none()).then(|| {
                let href = format!("/devices/{device}/schedules/new/{}/{}", o.script_id, o.number);
                view! { <p><a href=href>"Schedule this revision"</a></p> }
            });
            let title = format!("{} · revision {} · {}", o.name, o.number, o.risk);
            let signed = matches!(o.risk.as_str(), "C2" | "C3").then(|| {
                view! { <p class="muted">"This class needs a run signature: after you start it, sign the run with flyw8t-sign and upload it."</p> }
            });
            let body = match o.blocked {
                Some(why) => view! { <p class="muted">{format!("Cannot run here: {why}.")}</p> }.into_any(),
                None => view! {
                    <form method="post" action=action.clone()>
                        <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                        <input type="hidden" name="script" value=o.script_id.to_string()/>
                        <input type="hidden" name="number" value=o.number.to_string()/>
                        {asks}
                        <label>"Timeout (seconds)"<input type="number" name="timeout" min="1" max="3600" value="300"/></label>
                        <label>"Delivery window"<select name="delivery">
                            <option value="default">"Server default"</option>
                            <option value="hour">"Up to 1 hour"</option>
                            <option value="day">"Up to 24 hours"</option>
                            <option value="week">"Up to 7 days"</option>
                        </select></label>
                        <p class="muted small">"An offline agent can receive the run on its next check-in within this window. Signed runs also expire when the signature expires."</p>
                        {signed}
                        <button type="submit">"Start run"</button>
                    </form>
                }
                .into_any(),
            };
            view! { <section class="card"><h2>{title}</h2>{body}{schedule}</section> }
        })
        .collect_view();
    let body = view! {
        <p class="crumbs"><a href=back>{hostname.to_string()}</a>" / "</p>
        <h1>"Run an approved script"</h1>
        <p>{format!("On {hostname}")}</p>
        <p class="device-links">
            <a href=format!("/devices/{device}/schedules")>"Script schedules"</a>
            <a href="/scripts">"Browse script library"</a>
        </p>
        {empty.then(|| view! {
            <p class="empty">"No approved revisions are available for this device."</p>
            <p>"Open the script library to review or approve a Windows revision. For the first run on a device, verify its trust pin locally."</p>
            {ctx.is_admin.then(|| view! { <p><a href="/admin/trust">"Check script trust setup"</a></p> })}
        })}
        {(!empty).then(|| view! {
            <p>"Runs under the Windows agent’s account, typically LocalSystem when installed as a service. The result shows the account reported by the agent."</p>
        })}
        {forms}
        {(!device_key.is_empty()).then(|| view! {
            <details class="card">
                <summary>"Device key for signing"</summary>
                <p class="mono device-signing-key">{device_key.to_string()}</p>
                <p class="muted">"Compare the key id with "<code>"flyw8t-agent status"</code>" on the device before adding it to "<code>"flyw8t-sign device add"</code>"."</p>
            </details>
        })}
    };
    shell("Run a script", ctx, Nav::Devices, None, body)
}

/// Signing a C2 or C3 run and uploading the signature.
pub fn authorize_run_page(
    ctx: &PageCtx,
    job: uuid::Uuid,
    risk: &str,
    device_key: &str,
    waiting: bool,
    error: Option<String>,
) -> String {
    let request = format!("/jobs/{job}/run-request.json");
    let action = format!("/jobs/{job}/authorization");
    let back = format!("/jobs/{job}");
    let error = error.map(|e| view! { <p class="flash bad">{format!("Refused: {e}")}</p> });
    let form = if waiting {
        view! {
            {(risk == "C2").then(|| view! {
                <p>"A C2 run must be signed by a different person from every approver of this revision."</p>
            })}
            <ol>
                <li>"Download the "<a href=request>"run request"</a>"."</li>
                <li><code>"flyw8t-sign authorize --key root.key --request run-request.json --out run-signature.json"</code>
                    " on your own machine. It checks the revision, its approvals and the device ("<span class="mono device-signing-key">{device_key.to_string()}</span>") against what it holds itself, and shows what it signs."</li>
                <li>"Paste run-signature.json here. "{format!("A {risk} signature is valid for a short time only.")}</li>
            </ol>
            <form method="post" action=action>
                <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                <label>"Run signature"<textarea name="authorization" rows="6" maxlength="65536" required></textarea></label>
                <button type="submit">"Upload and run"</button>
            </form>
        }
        .into_any()
    } else {
        view! { <p>"This run is no longer waiting for a signature."</p> }.into_any()
    };
    let body = view! {
        <p class="crumbs"><a href=back>"Job"</a>" / "</p>
        <h1>"Sign this run"</h1>
        {error}
        <section class="card">{form}</section>
    };
    shell("Sign a run", ctx, Nav::Jobs, None, body)
}

/// The trust page (ADR-0015 build step 3).
pub fn trust_page(
    ctx: &PageCtx,
    t: Option<TrustView>,
    rp_id: String,
    origin: String,
    passkeys: Vec<(uuid::Uuid, String)>,
) -> String {
    let has_passkey = !passkeys.is_empty();
    let keys = passkeys
        .into_iter()
        .map(|(id, name)| {
            let href = format!("/account/passkeys/{id}/signer.json");
            view! { <li><a href=href>{name}</a></li> }
        })
        .collect_view();
    let draft = if has_passkey {
        format!("flyw8t-sign draft-genesis --key root.key --person \"Your Name\" --rp-id {rp_id} --origin {origin} --signer passkey-signer.json --out draft.json")
    } else {
        format!("flyw8t-sign draft-genesis --key root.key --person \"Your Name\" --rp-id {rp_id} --origin {origin} --out draft.json")
    };
    let upload = |label: &'static str| {
        view! {
            <form method="post" action="/admin/trust/versions">
                <input type="hidden" name="csrf" value=ctx.csrf.clone()/>
                <label>{label}<textarea name="version" rows="8" maxlength="1048576" required></textarea></label>
                <button type="submit">"Store version"</button>
            </form>
        }
    };
    let body = match t {
        None => view! {
            <h1>"Script trust"</h1>
            <p>"No trust list yet. Set it up once for this console, then pin it on each device before its first script run."</p>
            <section class="card">
                <h2>"Create the trust list"</h2>
                <ol>
                    <li>
                        {if has_passkey {
                            view! { <p>"Download the public signer file for the passkey you want to use to approve C0 and C1 revisions."</p><ul>{keys}</ul> }.into_any()
                        } else {
                            view! { <p><a href="/account/passkeys/new">"Add a passkey"</a>" for browser approval and return here to download its public signer file. For offline-only approval, continue with the commands below."</p> }.into_any()
                        }}
                    </li>
                    <li>
                        <p>"Create the root key on your signing workstation. Keep the key and an independent backup under your control."</p>
                        <p><code>"flyw8t-sign keygen --out root.key"</code></p>
                    </li>
                    <li>
                        <p>"Draft the list and review the signers before signing it."</p>
                        {has_passkey.then(|| view! {
                            <p>"If you hold both keys, pass the "<code>"person_id"</code>" from the signer file with "<code>"--person-id"</code>" when drafting the root entry. Script trust then recognizes both keys as yours."</p>
                        })}
                        <p><code>{draft}</code></p>
                        <p><code>"flyw8t-sign genesis --key root.key --draft draft.json --out genesis.json"</code></p>
                    </li>
                    <li>"Save the trust fingerprint printed by the signing tool in your own records. Paste the signed genesis.json below."</li>
                </ol>
                {upload("Signed first version")}
            </section>
            <section class="card">
                <h2>"Before the first run"</h2>
                <p>"Pin your independently recorded fingerprint and the expected organization on the device. Then open a saved script revision and approve it. A C0 or C1 revision is ready to run once it has a valid approval and the device has a verified pin."</p>
            </section>
        }
        .into_any(),
        Some(t) => {
            let signers = t
                .signers
                .into_iter()
                .map(|s| {
                    view! {
                        <tr><td>{s.person}</td><td>{s.kind}</td><td>{s.role}</td><td>{s.may_approve}</td><td class="mono">{s.key_id}</td></tr>
                    }
                })
                .collect_view();
            let list = |items: Vec<String>| {
                if items.is_empty() {
                    view! { <p class="muted">"None."</p> }.into_any()
                } else {
                    view! { <ul>{items.into_iter().map(|i| view! { <li class="mono">{i}</li> }).collect_view()}</ul> }.into_any()
                }
            };
            view! {
                <h1>"Script trust"</h1>
                <p class="muted">"Compare this server’s fingerprint with your independent records. Check which trust list a device holds with "<code>"flyw8t-agent trust status"</code>" before its first script run."</p>
                <dl class="facts card">
                    <dt>"Fingerprint"</dt><dd class="mono">{t.fingerprint}</dd>
                    <dt>"Deployment"</dt><dd class="mono">{t.deployment}</dd>
                    <dt>"Version"</dt><dd>{t.version}</dd>
                    <dt>"Head"</dt><dd class="mono">{t.head}</dd>
                    <dt>"Relying party"</dt><dd>{t.rp_id}" · "{t.origins.join(", ")}</dd>
                    <dt>"Threshold"</dt><dd>{format!("{} different list admins", t.threshold)}</dd>
                    <dt>"Chain"</dt><dd><a href="/admin/trust/chain.json">"Download"</a>" for "<code>"flyw8t-sign trust import"</code>" or "<code>"trust update"</code></dd>
                </dl>
                <section class="card">
                    <h2>"Signers"</h2>
                    <table class="list">
                        <thead><tr><th>"Person"</th><th>"Kind"</th><th>"Role"</th><th>"May approve up to"</th><th>"Key id"</th></tr></thead>
                        <tbody>{signers}</tbody>
                    </table>
                    <h3>"Removed keys"</h3>{list(t.removed)}
                    <h3>"Revoked revisions"</h3>{list(t.revoked)}
                </section>
                <section class="card">
                    <h2>"Next version"</h2>
                    <p>"Edit the head into the next version (version + 1, previous = the head above), sign it with "<code>"flyw8t-sign sign-list"</code>", and paste it here."</p>
                    {upload("Signed next version")}
                </section>
            }
            .into_any()
        }
    };
    shell("Script trust", ctx, Nav::Admin, None, body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flyw8t_domain::job::Verification;
    use uuid::Uuid;

    fn ctx() -> PageCtx {
        PageCtx {
            user_id: Uuid::nil(),
            user_name: "Ada <script>".into(),
            role: "admin",
            csrf: "tok\"en".into(),
            now: OffsetDateTime::UNIX_EPOCH + Duration::days(1),
            can_run: true,
            is_admin: true,
            can_view_device_activity: true,
            can_enroll: true,
            can_support: true,
            can_control: true,
            can_manage_devices: true,
            can_retire: true,
            can_view_scripts: true,
            can_run_scripts: true,
            flash: None,
            version: "9.9.9",
            is_alpha: false,
            family: Vec::new(),
        }
    }

    #[test]
    fn mobile_install_and_reopen_pages_are_inert() {
        for available in [true, false] {
            for apple in [true, false] {
                let setup = mobile_page(available, apple);
                let join = join_page(apple, !apple, available);
                assert!(!setup.contains("<script") && !setup.contains("<form"));
                for page in [&setup, &join] {
                    assert_eq!(page.contains("iPhone or iPad"), apple);
                    assert_eq!(page.contains("android.apk"), !apple && available);
                    assert!(!page.contains("/mobile/join"));
                }
                assert!(join.contains(r#"action="/join""#));
                assert!(join.contains(r#"id="join-fallback" hidden"#));
                assert_eq!(join.contains("open-app"), !apple);
            }
        }
    }

    #[test]
    fn phone_invitation_is_scoped_to_enabled_channels_and_the_creator() {
        let context = PageCtx {
            is_alpha: true,
            ..ctx()
        };
        let orgs = vec![OrgRef {
            id: Uuid::nil(),
            name: "Sample".into(),
        }];
        let stable = ctx();
        let start = |ctx: &PageCtx, orgs| {
            support_list_page(ctx, vec![], orgs, None, None, true, ctx.is_alpha)
        };
        let form = start(&context, orgs.clone());
        assert!(form.contains("Help someone"));
        assert_eq!(form.matches("Create invitation").count(), 1);
        assert!(form.contains("Advanced support options"));
        assert!(!form.contains("support-kind"));
        assert!(form.contains("up to 2 hours"));
        assert!(form.contains("/mobile/setup.png"));
        assert!(
            support_list_page(&stable, vec![], orgs.clone(), None, None, true, true)
                .contains("mobile-create")
        );
        assert!(!start(&stable, orgs).contains("mobile-create"));
        assert!(!start(&context, vec![]).contains("mobile-create"));

        let id = Uuid::nil();
        let now = context.now;
        let invitation = SupportInvite {
            session_id: id,
            code: "123 456 789".into(),
            link: "https://support.example/join#fixture".into(),
            entry_url: "https://support.example/join".into(),
            minutes: 10,
        };
        let mut session = SupportSessionView {
            id,
            mobile: true,
            created_by: "Technician".into(),
            organization: "Sample".into(),
            linked_device: None,
            observer: false,
            note: None,
            state: "waiting",
            state_label: "Waiting",
            terminal: false,
            capabilities: vec!["view_screen".into()],
            created_at: now,
            invite_expires_at: now + Duration::minutes(10),
            ended_at: None,
            end_reason: None,
            now,
        };
        let render = |s| support_session_page(&context, s, "[]", Some(invitation.clone()));
        let html = render(session.clone());
        let src = format!(r#"src="{}""#, support_script_url());
        assert!(src.starts_with(r#"src="/static/support.js?v="#));
        assert!(html.contains(&src));
        assert!(join_page(true, false, false).contains(&src));
        assert!(join_review(id, "[]", "Helper", "Sample", "example.org").contains(&src));
        assert!(html.contains(r#"data-mobile="1""#));
        assert!(html.contains(r#"data-invite-ms="600000""#));
        assert!(html.contains(r#"class="qr""#));
        assert!(html.contains(&invitation.link));
        assert!(html.contains(&invitation.code));
        assert!(html.contains("Copy link"));
        assert!(html.contains("New invitation"));
        assert!(html.contains("6-digit security code"));
        assert!(html.contains("Up to 2 hours"));
        assert!(!html.contains("screenshot-status"));
        session.observer = true;
        let observed = render(session.clone());
        assert!(!observed.contains(&invitation.link));
        assert!(!observed.contains("mobile-replace"));
        assert!(!observed.contains("/static/support.js"));
        session.observer = false;
        session.state = "authorizing";
        assert!(!render(session).contains(&invitation.code));
    }

    #[test]
    fn lookout_brand_keeps_the_home_name_and_login_heading() {
        let page = shell(
            "Overview",
            &ctx(),
            Nav::Overview,
            None,
            view! { <p>"Fleet"</p> },
        );
        assert!(page.contains("aria-label=\"flyw8t home\""));
        assert!(page.contains("/static/console/mark.svg"));
        assert!(page.contains("/static/console/wordmark.svg"));
        assert!(page.contains("fw-word console-collapse"));
        for alpha in [false, true] {
            let ceremony = WebAuthnCeremony {
                action: "/login/passkey".into(),
                options: "{}".into(),
                error: None,
            };
            for login in [
                login_page(None, false, "", false, alpha),
                passkey_sign_in_page(ceremony, "", alpha),
            ] {
                assert_eq!(login.matches("<h1").count(), 1);
                assert_eq!(login.matches("alt=\"flyw8t\"").count(), 1);
                assert_eq!(login.contains("alpha-marker"), alpha);
                assert!(login.contains("/static/console/wordmark-ink.svg"));
                assert!(login.contains("/static/console/wordmark.svg"));
            }
        }
    }

    #[test]
    fn alpha_marker_appears_only_when_enabled() {
        let render_console = |ctx: &PageCtx| {
            shell(
                "Overview",
                ctx,
                Nav::Overview,
                None,
                view! { <p>"Fleet"</p> },
            )
        };
        let context = ctx();
        let console = render_console(&context);
        let (_, footer) = console.split_once("<footer ").unwrap();
        let (footer, _) = footer.split_once("</footer>").unwrap();
        assert!(footer.contains("Flyw8t Server 9.9.9"));
        assert!(footer.contains("Privacy notice"));
        assert!(!console.contains("pre-release"));
        assert!(!console.contains("alpha-marker"));
        assert!(!login_page(None, false, "", false, false).contains("alpha-marker"));
        let alpha = PageCtx {
            is_alpha: true,
            ..context
        };
        assert!(render_console(&alpha).contains("ALPHA"));
        assert!(login_page(None, false, "", false, true).contains("ALPHA"));
    }

    #[test]
    fn c2_signing_page_explains_independent_signer_requirement() {
        let hint =
            "A C2 run must be signed by a different person from every approver of this revision.";
        let job = Uuid::nil();
        assert!(authorize_run_page(&ctx(), job, "C2", "key", true, None).contains(hint));
        assert!(!authorize_run_page(&ctx(), job, "C3", "key", true, None).contains(hint));
        assert!(!authorize_run_page(&ctx(), job, "C2", "key", false, None).contains(hint));
        assert!(authorize_run_page(&ctx(), job, "C2", "key", true, None)
            .contains("class=\"mono device-signing-key\""));
        assert!(run_script_page(&ctx(), job, "device", "key", vec![])
            .contains("class=\"mono device-signing-key\""));
    }

    #[test]
    fn browser_approval_follows_the_complete_escaped_revision_review() {
        let ready = || {
            BrowserApprovalStep::Ready(BrowserApproval {
                approved_at: 1234,
                options: "{}".into(),
                credentials: vec![(Uuid::nil(), "Lab key".into())],
            })
        };
        let render = |risk: &str, trusted, can_edit, step| {
            script_revision_page(
                &ctx(),
                ScriptView {
                    id: Uuid::nil(),
                    name: "Review fixture".into(),
                    description: String::new(),
                    organization: None,
                    language: "powershell".into(),
                    language_label: "PowerShell",
                    extension: "ps1",
                },
                RevisionView {
                    number: 1,
                    source: "Write-Output first\nWrite-Output <script>\u{202e}last".into(),
                    risk_class: risk.into(),
                    parameters: "Label = ask \"check\u{200b}label\"".into(),
                    hash: "revision-hash".into(),
                    note: String::new(),
                    author: "Author".into(),
                    created_at: OffsetDateTime::UNIX_EPOCH,
                    checker: None,
                    unchecked: None,
                },
                vec![],
                vec![],
                None,
                ApprovalsView {
                    trusted,
                    browser: Some(step),
                    ..Default::default()
                },
                can_edit,
            )
        };
        let html = render("C0", true, true, ready());
        let button = html.find("Approve with passkey").unwrap();
        assert!(html.find("1 | Write-Output first").unwrap() < button);
        assert!(
            html.find("Write-Output &lt;script&gt;\\u{202e}last")
                .unwrap()
                < button
        );
        assert!(html.find("check\\u{200b}label").unwrap() < button);
        assert!(!html.contains(['\u{202e}', '\u{200b}']));
        assert!(html.contains("name=\"approved_at\" value=\"1234\""));
        assert!(html.contains("name=\"passkey_id\""));
        assert!(html.contains("/approvals/passkey"));
        assert!(html.contains("/static/passkey.js"));
        assert!(html.contains("--key signer.key"));
        assert!(render("C1", true, true, ready()).contains("Approve with passkey"));
        for html in [
            render("C2", true, true, ready()),
            render("C3", true, true, ready()),
            render("C0", false, true, ready()),
            render("C0", true, false, ready()),
        ] {
            assert!(!html.contains("Approve with passkey"));
            assert!(!html.contains("/static/passkey.js"));
        }
        let sudo = render("C0", true, true, BrowserApprovalStep::ConfirmSudo);
        assert!(sudo.contains(&format!("/sudo?next=/scripts/{}/revisions/1", Uuid::nil())));
        assert!(!sudo.contains("Approve with passkey"));
        assert!(!sudo.contains("/static/passkey.js"));
        assert!(
            render("C0", true, true, BrowserApprovalStep::RegisterPasskey)
                .contains("href=\"/account/passkeys/new\"")
        );
        assert!(render("C1", true, true, BrowserApprovalStep::AskTrustAdmin)
            .contains("href=\"/account#passkeys\""));
    }

    fn first_page() -> JobsView {
        JobsView {
            page: 1,
            ..Default::default()
        }
    }

    #[test]
    fn terminal_policy_shows_only_an_agent_reported_account() {
        let render = |account| {
            background_terminal_policy_result(
                &ctx(),
                Uuid::nil(),
                "Device",
                BackgroundTerminalPolicyCheck::Enabled,
                BackgroundTerminalStep::Policy(None),
                account,
            )
        };
        let legacy = render(None);
        assert!(!legacy.contains("Current agent account"));
        for (account, label) in [
            (
                WindowsExecutionAccount::LocalSystem,
                "LocalSystem (NT AUTHORITY\\SYSTEM)",
            ),
            (WindowsExecutionAccount::LocalService, "Local Service"),
            (WindowsExecutionAccount::NetworkService, "Network Service"),
            (
                WindowsExecutionAccount::OtherWindowsAccount,
                "Other Windows account",
            ),
        ] {
            let html = render(Some(account));
            assert!(html.contains("Current agent account:"));
            assert!(html.contains(label));
            assert!(html.contains("Interactive PowerShell sessions are still in development."));
        }
    }

    #[test]
    fn live_terminal_uses_admission_and_same_origin_assets() {
        let device = Uuid::from_u128(1);
        let session = Uuid::from_u128(2);
        let account = TerminalAccount::LocalSystem;
        let check = background_terminal_policy_result(
            &ctx(),
            device,
            "Test device",
            BackgroundTerminalPolicyCheck::Enabled,
            BackgroundTerminalStep::LivePolicy {
                admission: "one-time".into(),
                signed_in_available: false,
            },
            Some(WindowsExecutionAccount::LocalSystem),
        );
        assert!(check.contains(&format!("/devices/{device}/background-terminal/admission")));
        assert!(check.contains("name=\"start_terminal\" value=\"1\""));
        assert!(check.contains("Open background terminal"));
        assert!(check.contains("LocalSystem"));
        assert!(!check.contains("signed_in_user"));

        let page = background_terminal_page(&ctx(), device, "<script> device", session, account);
        assert!(page.contains(&format!(
            "data-terminal-ws=\"/devices/{device}/background-terminal/sessions/{session}/ws\""
        )));
        assert!(page.contains("data-terminal-account=\"local_system\""));
        assert!(!page.contains("data-terminal-consent-wait-ms="));
        assert!(page.contains("data-terminal-csrf=\"tok&quot;en\""));
        assert!(page.contains("&lt;script&gt; device"));
        assert!(page.contains("/static/xterm.css"));
        assert!(page.find("/static/xterm.js").unwrap() < page.find("/static/terminal.js").unwrap());
    }

    #[test]
    fn signed_in_terminal_offers_a_separate_approval_request() {
        let device = Uuid::from_u128(1);
        let check = background_terminal_policy_result(
            &ctx(),
            device,
            "Test device",
            BackgroundTerminalPolicyCheck::Enabled,
            BackgroundTerminalStep::LivePolicy {
                admission: "one-time".into(),
                signed_in_available: true,
            },
            Some(WindowsExecutionAccount::LocalSystem),
        );
        assert!(check.contains("Open background terminal"));
        assert!(check.contains("name=\"account\" value=\"signed_in_user\""));
        assert!(check.contains("Request signed-in user terminal"));
        assert!(check.contains("The person at the device must approve"));

        let page = background_terminal_page(
            &ctx(),
            device,
            "Test device",
            Uuid::from_u128(2),
            TerminalAccount::SignedInUser,
        );
        let consent_wait_ms =
            (TERMINAL_CONSENT_TIMEOUT + std::time::Duration::from_secs(10)).as_millis();
        assert!(page.contains(&format!(
            "data-terminal-consent-wait-ms=\"{consent_wait_ms}\""
        )));
        assert!(page.contains("data-terminal-account=\"signed_in_user\""));
        assert!(page.contains("Signed-in user (attended)"));
        assert!(page.contains("Requesting local approval"));
        assert!(page.contains("Cancel request"));
    }

    fn user(role: &str) -> UserDetail {
        UserDetail {
            directory: false,
            id: Uuid::nil(),
            email: "pat@example.com".into(),
            display_name: "Pat <img src=x>".into(),
            role: role.into(),
            disabled_at: None,
            created_at: OffsetDateTime::UNIX_EPOCH,
            organization_ids: vec![],
            mfa: false,
            passkeys: 0,
            sessions: 0,
            api_tokens: 0,
            password_changed_at: None,
            password_temporary: false,
            is_self: false,
            only_admin: false,
        }
    }

    #[test]
    fn a_users_page_offers_only_the_changes_that_can_be_made() {
        let html = crate::admin::user_page(&ctx(), user("technician"), vec![], None);
        assert!(!html.contains("<img src=x>"), "a name must be escaped");
        assert!(html.contains("Pat &lt;img src=x&gt;"));
        assert!(html.contains(r#"<select name="role""#));
        assert!(html.contains("/disable"));
        assert!(html.contains("/password"));
        // Yourself: no role choice, no disabling, and your password is changed on your own page.
        let mut me = user("admin");
        me.is_self = true;
        let html = crate::admin::user_page(&ctx(), me, vec![], None);
        assert!(!html.contains(r#"<select name="role""#));
        assert!(html.contains(r#"<input type="hidden" name="role" value="admin""#));
        assert!(!html.contains("/disable"));
        assert!(!html.contains("/password\""));
        // The only administrator, seen by someone else: the role stays and the account cannot be disabled.
        let mut last = user("admin");
        last.only_admin = true;
        let html = crate::admin::user_page(&ctx(), last, vec![], None);
        assert!(!html.contains(r#"<select name="role""#));
        assert!(!html.contains("/disable"));
        // A disabled account is offered enabling, not disabling.
        let mut off = user("readonly");
        off.disabled_at = Some(OffsetDateTime::UNIX_EPOCH);
        let html = crate::admin::user_page(&ctx(), off, vec![], None);
        assert!(html.contains("/enable"));
        assert!(!html.contains("/disable"));
    }

    #[test]
    fn the_audit_page_escapes_what_devices_and_people_put_in_the_log() {
        let row = AuditRow {
            id: 7,
            at: OffsetDateTime::UNIX_EPOCH,
            actor_label: "<script>alert(1)</script>".into(),
            channel: "agent".into(),
            action: "device.connect".into(),
            target_type: None,
            target_id: None,
            outcome: "success".into(),
            organization: Some("<b>Org".into()),
            detail: serde_json::json!({ "note": "</td><img src=x>" }),
            client_ip: Some("203.0.113.9".into()),
            credential: None,
        };
        let filter = AuditFilter {
            actor: "\"><script>".into(),
            action: "user.".into(),
            ..Default::default()
        };
        let html = crate::admin::audit_page(
            &ctx(),
            AuditPage {
                rows: vec![row],
                filter,
                older: Some(6),
                organizations: vec![],
            },
        );
        assert!(!html.contains("<script>alert"));
        assert!(!html.contains("<img src=x>"));
        assert!(!html.contains("<b>Org"));
        assert!(!html.contains(r#"value=""><script>"#));
        assert!(html.contains("203.0.113.9"));
        // The filters travel with the export and the next page, percent-encoded.
        assert!(html.contains("/audit.csv?actor=%22%3E%3Cscript%3E&amp;action=user."));
        assert!(html.contains("/audit?actor=%22%3E%3Cscript%3E&amp;action=user.&amp;before=6"));
    }

    #[test]
    fn configured_links_live_in_preferences_outside_navigation() {
        let mut c = ctx();
        assert!(!jobs_page(&c, vec![], first_page()).contains("Products"));
        c.family = vec![FamilyLink {
            label: "Desk <b>".into(),
            url: "https://desk.example.com/?a=1&b=2".into(),
        }];
        let html = jobs_page(&c, vec![], first_page());
        assert!(!html.contains("Products"));
        assert!(html.contains("Privacy notice"));
        assert!(html.contains(&format!("Flyw8t Server {}", c.version)));
        assert!(html.contains("External links"));
        assert!(html.contains("Desk &lt;b&gt;"));
        assert!(html
            .contains(r#"href="https://desk.example.com/?a=1&amp;b=2" rel="noopener noreferrer""#));
    }

    #[test]
    fn the_jobs_list_offers_the_pages_that_exist() {
        let one = jobs_page(&ctx(), vec![], first_page());
        assert!(!one.contains("pagination"), "one page needs no paging");
        let v = JobsView {
            page: 2,
            more: true,
            action: "net.ping".into(),
            state: Some(ExecState::Failed),
            batch: None,
        };
        let html = jobs_page(&ctx(), vec![], v);
        assert!(html.contains("/jobs?page=1&amp;state=failed&amp;action=net.ping"));
        assert!(html.contains("/jobs?page=3&amp;state=failed&amp;action=net.ping"));
        assert!(html.contains("Page 2"));
        let last = JobsView {
            page: 3,
            ..Default::default()
        };
        let html = jobs_page(&ctx(), vec![], last);
        assert!(html.contains(">Newer<"));
        assert!(!html.contains(">Older<"));
    }

    #[test]
    fn textarea_text_cannot_close_the_textarea() {
        let html = render(
            view! { <textarea>{textarea_text("a </textarea><script>x</script> &amp; b")}</textarea> },
        );
        assert!(
            html.contains(
                "<textarea>\na &lt;/textarea>&lt;script>x&lt;/script> &amp;amp; b</textarea>"
            ),
            "{html}"
        );
        assert_eq!(html.matches("</textarea>").count(), 1);
    }

    fn job(state: ExecState, v: Verification) -> JobRow {
        JobRow {
            id: Uuid::from_u128(1),
            device_id: Uuid::from_u128(2),
            hostname: "<img src=x>".into(),
            organization: OrgRef {
                id: Uuid::from_u128(3),
                name: "Org".into(),
            },
            action: "net.ping".into(),
            params: "target=1.1.1.1".into(),
            state,
            verification: v,
            requested_by: "ada@example.com".into(),
            created_at: OffsetDateTime::UNIX_EPOCH,
            terminal_at: None,
        }
    }

    #[test]
    fn pages_escape_untrusted_text() {
        let html = jobs_page(
            &ctx(),
            vec![job(ExecState::Queued, Verification::Pending)],
            first_page(),
        );
        assert!(
            !html.contains("<img src=x>"),
            "device-reported hostname must be escaped"
        );
        assert!(!html.contains("Ada <script>"));
        assert!(html.contains("&lt;img src=x&gt;"));
        assert!(html.starts_with("<!doctype html>"));
    }

    #[test]
    fn only_verified_completion_shows_succeeded() {
        let html = jobs_page(
            &ctx(),
            vec![job(ExecState::Completed, Verification::Failed)],
            first_page(),
        );
        assert!(html.contains("Verification failed"));
        assert!(!html.contains(">Succeeded<"));
        let html = jobs_page(
            &ctx(),
            vec![job(ExecState::Dispatched, Verification::Pending)],
            first_page(),
        );
        assert!(html.contains(">Sent<"));
    }

    #[test]
    fn readonly_users_get_no_admin_navigation() {
        let mut c = ctx();
        c.is_admin = false;
        let html = jobs_page(&c, vec![], first_page());
        assert!(!html.contains("href=\"/admin\""));
        assert!(!html.contains("href=\"/audit\""));
    }
}
