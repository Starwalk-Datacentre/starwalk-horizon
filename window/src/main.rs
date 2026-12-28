//! StarWalk's window (contracts C9 4.1 and C10 3.4).
//!
//! The system starts it with a `starwalk:` link. It starts `sw`, draws the pages that `sw` makes, and sends back what the
//! person typed. It runs no script, loads nothing from anywhere, opens no address and holds no key. What it does without
//! a screen is in `crates/sw-window`.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::path::Path;
use std::process::ExitCode;

use sw_window::{Act, Desk, Reply, SW, Said, Sw, trusted};
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{
    ControlFlow, EventLoop, EventLoopBuilder, EventLoopProxy, EventLoopWindowTarget,
};
use tao::window::{Window, WindowBuilder, WindowId};
use wry::http::header::{CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE};
use wry::http::{Request, Response};
use wry::{NewWindowResponse, RequestAsyncResponder, WebView, WebViewBuilder};

/// The address of the window's own pages. Nothing else has it.
const SCHEME: &str = "starwalk-window";
const HOME: &str = "starwalk-window://localhost";
/// The colour behind a page, so that a new window does not flash.
const BACK: (u8, u8, u8, u8) = (27, 27, 27, 255);
/// The most windows at once. A page in a browser can press a link too, and must not fill the screen.
#[cfg(target_os = "macos")]
const MOST: usize = 4;

/// What happens outside of the system's own events.
enum Mine {
    /// The web view of a window asks for something.
    Asked(WindowId, Request<Vec<u8>>, RequestAsyncResponder),
    /// The `sw` of a window says something.
    Said(WindowId, Said),
    /// Time to look whether a link came.
    #[cfg(target_os = "macos")]
    Started,
}

/// One window, with its `sw`.
struct One {
    window: Window,
    view: WebView,
    desk: Desk<RequestAsyncResponder>,
    sw: Option<Sw>,
}

fn response(reply: Reply) -> Response<std::borrow::Cow<'static, [u8]>> {
    let made = Response::builder()
        .status(reply.status)
        .header(CONTENT_TYPE, reply.kind)
        .header(CONTENT_SECURITY_POLICY, Reply::POLICY)
        // A page can show what somebody approves. It stays in no store.
        .header(CACHE_CONTROL, "no-store")
        .body(reply.body);
    made.unwrap_or_default()
}

impl One {
    /// Opens a window for this link, or for none.
    fn open(
        link: Option<&str>,
        target: &EventLoopWindowTarget<Mine>,
        proxy: &EventLoopProxy<Mine>,
    ) -> Option<One> {
        let window = WindowBuilder::new()
            .with_title("StarWalk")
            .with_inner_size(LogicalSize::new(560.0, 720.0))
            .with_min_inner_size(LogicalSize::new(400.0, 360.0))
            .with_background_color(BACK)
            .build(target)
            .ok()?;
        let id = window.id();
        let to = proxy.clone();
        let builder = WebViewBuilder::new()
            .with_asynchronous_custom_protocol(SCHEME.to_owned(), move |_, request, answer| {
                let _ = to.send_event(Mine::Asked(id, request, answer));
            })
            .with_background_color(BACK)
            .with_javascript_disabled()
            .with_incognito(true)
            .with_devtools(false)
            // Its own pages and nothing else: no address, no second window, no download, no file dropped on it.
            .with_navigation_handler(|to| {
                to.strip_prefix(HOME)
                    .is_some_and(|rest| rest.starts_with('/'))
            })
            .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
            .with_download_started_handler(|_, _| false)
            .with_drag_drop_handler(|_| true)
            .with_url(format!("{HOME}/"));
        #[cfg(target_os = "macos")]
        let view = builder.build(&window).ok()?;
        #[cfg(not(target_os = "macos"))]
        let view = {
            use tao::platform::unix::WindowExtUnix as _;
            use wry::WebViewBuilderExtUnix as _;
            builder.build_gtk(window.default_vbox()?).ok()?
        };
        let mut one = One {
            window,
            view,
            desk: Desk::new(),
            sw: None,
        };
        let Some(link) = link else {
            let acts = one.desk.no_link();
            one.act(acts);
            return Some(one);
        };
        let program = Path::new(SW);
        let acts = match trusted(program, 0) {
            Err(why) => one.desk.cannot(why),
            Ok(()) => {
                let to = proxy.clone();
                let started = Sw::start(program, link, move |said| {
                    let _ = to.send_event(Mine::Said(id, said));
                });
                match started {
                    Ok(sw) => {
                        one.sw = Some(sw);
                        Vec::new()
                    }
                    Err(_) => one.desk.end(false),
                }
            }
        };
        one.act(acts);
        one.window.set_focus();
        Some(one)
    }

    /// Does what the desk says. `false` when the window closes.
    fn act(&mut self, acts: Vec<Act<RequestAsyncResponder>>) -> bool {
        let mut stays = true;
        for act in acts {
            match act {
                Act::Answer(to, reply) => to.respond(response(reply)),
                Act::Load(path) => {
                    let _ = self.view.load_url(&format!("{HOME}{path}"));
                }
                // When `sw` is gone its end is told by itself.
                Act::Send(page, body) => {
                    if let Some(sw) = &mut self.sw {
                        let _ = sw.send(page, body);
                    }
                }
                Act::Close => stays = false,
            }
        }
        stays
    }
}

/// The menu of a Mac. The keys for copy and paste work only because it has them.
#[cfg(target_os = "macos")]
fn menu() -> Option<muda::Menu> {
    use muda::{Menu, PredefinedMenuItem as Item, Submenu};
    let app = Submenu::with_items("StarWalk", true, &[&Item::quit(None)]).ok()?;
    let edit = [
        &Item::undo(None) as &dyn muda::IsMenuItem,
        &Item::cut(None),
        &Item::copy(None),
        &Item::paste(None),
        &Item::select_all(None),
    ];
    let edit = Submenu::with_items("Edit", true, &edit).ok()?;
    let window = Submenu::with_items("Window", true, &[&Item::close_window(None)]).ok()?;
    let menu = Menu::with_items(&[&app, &edit, &window]).ok()?;
    menu.init_for_nsapp();
    Some(menu)
}

fn main() -> ExitCode {
    let events: EventLoop<Mine> = EventLoopBuilder::with_user_event().build();
    let proxy = events.create_proxy();
    let mut open: HashMap<WindowId, One> = HashMap::new();
    #[cfg(target_os = "macos")]
    let _menu = menu();
    // On Linux the link is the first argument. On a Mac the system sends it as an event, a moment after the start.
    #[cfg(not(target_os = "macos"))]
    {
        let link = std::env::args_os().nth(1);
        let link = link.map(|link| link.to_string_lossy().into_owned());
        let link = link.filter(|link| !link.is_empty());
        let Some(one) = One::open(link.as_deref(), &events, &proxy) else {
            return ExitCode::FAILURE;
        };
        open.insert(one.window.id(), one);
    }
    #[cfg(target_os = "macos")]
    {
        let later = proxy.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(700));
            let _ = later.send_event(Mine::Started);
        });
    }
    events.run(move |event, target, flow| {
        *flow = ControlFlow::Wait;
        let (id, stays) = match event {
            Event::UserEvent(Mine::Asked(id, request, answer)) => {
                let Some(one) = open.get_mut(&id) else { return };
                let method = request.method().as_str().to_owned();
                let path = request.uri().path().to_owned();
                let acts = one.desk.asked(&method, &path, request.into_body(), answer);
                (id, one.act(acts))
            }
            Event::UserEvent(Mine::Said(id, said)) => {
                let Some(one) = open.get_mut(&id) else { return };
                let acts = match said {
                    Said::Page(page) => one.desk.page(page),
                    Said::Ended(well) => one.desk.end(well),
                };
                (id, one.act(acts))
            }
            Event::WindowEvent {
                window_id,
                event: WindowEvent::CloseRequested | WindowEvent::Destroyed,
                ..
            } => (window_id, false),
            #[cfg(target_os = "macos")]
            Event::Opened { urls } => {
                for url in urls {
                    if open.len() < MOST
                        && let Some(one) = One::open(Some(url.as_str()), target, &proxy)
                    {
                        open.insert(one.window.id(), one);
                    }
                }
                return;
            }
            #[cfg(target_os = "macos")]
            Event::UserEvent(Mine::Started) | Event::Reopen { .. } => {
                if open.is_empty()
                    && let Some(one) = One::open(None, target, &proxy)
                {
                    open.insert(one.window.id(), one);
                }
                return;
            }
            _ => return,
        };
        let _ = target;
        if !stays {
            // `sw` hears that the pipe is closed, and ends too.
            open.remove(&id);
            if open.is_empty() {
                *flow = ControlFlow::Exit;
            }
        }
    });
}
