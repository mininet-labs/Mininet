//! The everyday screens: one frame around four familiar ways of browsing.
//!
//! - **Home** is a feed of short posts from people you follow.
//! - **Shorts** shows one clip at a time, full height, playing by itself.
//! - **Videos** is a grid, and a watch page with what is next beside it.
//! - **Communities** is a list of discussions with votes.
//!
//! All four read the same signed objects on this device. Order is always one
//! the person picked (newest, or most supported); nothing here ranks by
//! watch time, and nothing about viewing is recorded or sent.

use super::*;
use std::collections::HashSet;

const FEED_WIDTH: f32 = 640.0;
/// Below this, the navigation shows pictures only.
const WIDE: f32 = 980.0;
const TOAST: Duration = Duration::from_secs(6);
/// One wheel turn moves one clip, however many events it sends.
const WHEEL_PAUSE: Duration = Duration::from_millis(450);
const COMMUNITY_REFRESH: Duration = Duration::from_secs(15);
/// Communities read into the combined list.
const MAX_JOINED: usize = 20;

type Community = (mini_objects::ObjectId, String, String, usize, bool);

/// A discussion with the community it belongs to.
#[derive(Clone)]
struct Topic {
    community: mini_objects::ObjectId,
    community_name: String,
    node: discussion::Node,
}

/// What these screens remember between frames.
#[derive(Default)]
pub(super) struct ShellState {
    search: String,
    communities: Vec<Community>,
    communities_read: Option<Instant>,
    topics: Vec<Topic>,
    topics_order: Option<discussion::Order>,
    open_topic: Option<mini_objects::ObjectId>,
    /// Started once by itself; after that the person is in charge.
    autoplayed: Option<mini_objects::ObjectId>,
    wheel_at: Option<Instant>,
    shorts_comments: bool,
    last_view: Option<View>,
    to_top: bool,
    focus_composer: bool,
    toast: Option<(String, Instant)>,
}

impl ShellState {
    /// Something in a community changed; read again on the next frame.
    pub fn communities_changed(&mut self) {
        self.communities_read = None;
    }
}

/// Screens that fill the window without a title or a status line.
pub(super) fn is_everyday(view: View) -> bool {
    matches!(
        view,
        View::Home
            | View::Discover
            | View::Media
            | View::Shorts
            | View::Watch
            | View::Channel
            | View::Communities
    )
}

/// Largest size with the picture's shape that fits, enlarging small clips.
fn contain(size: egui::Vec2, room: egui::Vec2) -> egui::Vec2 {
    size * (room.x / size.x.max(1.0)).min(room.y / size.y.max(1.0))
}

const WHOLE: egui::Rect = egui::Rect {
    min: egui::pos2(0.0, 0.0),
    max: egui::pos2(1.0, 1.0),
};

/// Draw in a chosen spot without moving where the next thing goes.
fn place(ui: &mut egui::Ui, at: egui::UiBuilder, add: impl FnOnce(&mut egui::Ui)) {
    add(&mut ui.new_child(at));
}

/// "1 comment", "3 comments".
fn counted(count: usize, one: &str) -> String {
    format!("{count} {one}{}", if count == 1 { "" } else { "s" })
}

/// First characters of a text, on one paragraph.
fn excerpt(text: &str, limit: usize) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= limit {
        flat
    } else {
        format!(
            "{}…",
            flat.chars().take(limit).collect::<String>().trim_end()
        )
    }
}

/// A round button drawn over or beside a clip, with a count below.
fn round_action(ui: &mut egui::Ui, glyph: &str, below: &str, hover: &str) -> bool {
    let clicked = ui
        .add_sized(
            [48.0, 48.0],
            egui::Button::new(egui::RichText::new(glyph).size(20.0))
                .fill(theme::CARD_HOVER)
                .stroke(egui::Stroke::NONE)
                .corner_radius(24.0),
        )
        .on_hover_text(hover)
        .clicked();
    ui.add_sized(
        [48.0, 14.0],
        egui::Label::new(egui::RichText::new(below).small().strong()),
    );
    clicked
}

/// A tab with a line under the chosen one.
fn tab(ui: &mut egui::Ui, selected: bool, label: &str, width: f32) -> bool {
    let (rect, response) = ui.allocate_exact_size(egui::vec2(width, 44.0), egui::Sense::click());
    if response.hovered() {
        ui.painter().rect_filled(rect, 0.0, theme::CARD);
    }
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        egui::FontId::proportional(15.5),
        if selected {
            theme::TEXT_PRIMARY
        } else {
            theme::TEXT_SECONDARY
        },
    );
    if selected {
        ui.painter().rect_filled(
            egui::Rect::from_center_size(
                rect.center_bottom() - egui::vec2(0.0, 2.0),
                egui::vec2(64.0, 4.0),
            ),
            2.0,
            theme::ACCENT,
        );
    }
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel, true, selected, label)
    });
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked()
}

/// A rounded filter such as "Music".
fn chip(ui: &mut egui::Ui, selected: bool, label: &str) -> bool {
    let (fill, text) = if selected {
        (theme::TEXT_PRIMARY, theme::BG)
    } else {
        (theme::CARD_HOVER, theme::TEXT_PRIMARY)
    };
    ui.add(
        egui::Button::new(egui::RichText::new(label).color(text))
            .fill(fill)
            .stroke(egui::Stroke::NONE)
            .corner_radius(8.0),
    )
    .clicked()
}

impl MininetApp {
    fn me(&self) -> (String, String) {
        let profile = self
            .workspace
            .as_ref()
            .and_then(Workspace::current_profile)
            .map(|profile| profile.display_name);
        let did = self
            .workspace
            .as_ref()
            .and_then(|workspace| workspace.human.as_ref())
            .map(|did| did.as_str().to_owned())
            .unwrap_or_default();
        (profile.unwrap_or_else(|| "You".into()), did)
    }

    pub(super) fn open_channel(&mut self, did: &str) {
        self.channel_did = Some(did.to_owned());
        self.view = View::Channel;
    }

    pub(super) fn open_watch(&mut self, post: &mini_objects::ObjectId) {
        self.watch_target = Some(post.clone());
        self.reply_target = None;
        self.shell.autoplayed = None;
        self.shell.to_top = true;
        self.view = View::Watch;
    }

    /// Bookkeeping that must happen once per frame, before drawing.
    pub(super) fn shell_tick(&mut self) {
        if self.shell.last_view.is_none() && self.follows_nobody() {
            self.timeline_scope = timeline::Scope::Everyone;
        }
        if self.shell.last_view != Some(self.view) {
            let playing = |view| matches!(view, Some(View::Shorts | View::Watch));
            if playing(self.shell.last_view) && self.view != View::Watch {
                self.stop_video();
            }
            // The feed is remembered; a page about one thing starts at its top.
            self.shell.to_top |= matches!(self.view, View::Watch | View::Channel);
            self.shell.last_view = Some(self.view);
        }
        if self
            .shell
            .communities_read
            .is_none_or(|read| read.elapsed() > COMMUNITY_REFRESH)
        {
            self.shell.communities_read = Some(Instant::now());
            self.shell.communities = self
                .workspace
                .as_ref()
                .map(|workspace| workspace.communities())
                .unwrap_or_default();
            self.shell.topics_order = None;
        }
        if self.view == View::Communities
            && self.open_community.is_none()
            && self.shell.topics_order != Some(self.discussion_order)
        {
            self.read_topics();
        }
    }

    /// Scroll position is kept per screen, and reset for a new subject.
    pub(super) fn scroll_area(&mut self) -> egui::ScrollArea {
        let area = egui::ScrollArea::vertical()
            .id_salt(("screen", self.view as u8))
            .auto_shrink([false, false]);
        if std::mem::take(&mut self.shell.to_top) {
            area.vertical_scroll_offset(0.0)
        } else {
            area
        }
    }

    // ----- frame ---------------------------------------------------------

    pub(super) fn top_bar(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("top_bar")
            .show_separator_line(false)
            .frame(
                egui::Frame::new()
                    .fill(theme::BG)
                    .inner_margin(egui::Margin::symmetric(16, 8)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.set_height(40.0);
                    let logo = theme::avatar(ui, "Mininet", "mininet", 30.0)
                        .union(ui.label(egui::RichText::new("Mininet").strong().size(19.0)))
                        .interact(egui::Sense::click())
                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                    if logo.clicked() {
                        self.view = View::Home;
                        self.shell.to_top = true;
                    }
                    let screen = ctx.screen_rect().width();
                    let width = (screen * 0.4).clamp(160.0, 560.0);
                    let left = (screen - width) / 2.0;
                    ui.add_space((left - ui.cursor().left()).max(12.0));
                    let search = ui.add_sized(
                        [width.min(ui.available_width() - 200.0), 36.0],
                        egui::TextEdit::singleline(&mut self.shell.search)
                            .hint_text(theme::hint("🔍  Search"))
                            .vertical_align(egui::Align::Center)
                            .margin(egui::Margin::symmetric(16, 4)),
                    );
                    if search.changed() {
                        self.timeline_query = self.shell.search.clone();
                        self.shell.to_top = true;
                        if !self.shell.search.trim().is_empty() {
                            self.view = View::Discover;
                        }
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        self.account_menu(ui);
                        self.create_menu(ui);
                        let (state, color) = self.connection_state();
                        if screen >= WIDE
                            && ui
                                .add(
                                    egui::Button::new(
                                        egui::RichText::new(format!("•  {state}"))
                                            .small()
                                            .color(color),
                                    )
                                    .frame(false),
                                )
                                .on_hover_text(self.connection_summary())
                                .clicked()
                        {
                            self.view = View::Connections;
                        }
                    });
                });
            });
    }

    fn create_menu(&mut self, ui: &mut egui::Ui) {
        ui.menu_button(egui::RichText::new("✏  Create").strong(), |ui| {
            ui.set_min_width(210.0);
            if ui.button("✏  Write a post").clicked() {
                self.view = View::Home;
                self.shell.to_top = true;
                self.shell.focus_composer = true;
                ui.close_menu();
            }
            if ui.button("🎬  Photo or video").clicked() {
                self.shell.to_top = true;
                self.compose_media();
                ui.close_menu();
            }
            if ui.button("💬  Discussion").clicked() {
                self.view = View::Communities;
                self.shell.open_topic = None;
                if self.open_community.is_none() {
                    self.notice = "Open the community you want to post in.".into();
                }
                ui.close_menu();
            }
        });
    }

    fn account_menu(&mut self, ui: &mut egui::Ui) {
        let (name, did) = self.me();
        let popup = ui.make_persistent_id("account-menu");
        let face = theme::avatar(ui, &name, &did, 34.0)
            .interact(egui::Sense::click())
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .on_hover_text("Your account");
        if face.clicked() {
            ui.memory_mut(|memory| memory.toggle_popup(popup));
        }
        egui::popup_below_widget(
            ui,
            popup,
            &face,
            egui::PopupCloseBehavior::CloseOnClick,
            |ui| {
                ui.set_min_width(230.0);
                ui.label(egui::RichText::new(&name).strong().size(16.0));
                ui.separator();
                if ui.button("👤  Your profile").clicked() {
                    self.open_channel(&did);
                }
                for (view, label) in [
                    (View::Creator, "✏  Edit profile"),
                    (View::Privacy, "🔒  Privacy and safety"),
                ] {
                    if ui.button(label).clicked() {
                        self.view = view;
                    }
                }
                ui.separator();
                let idle = self.app_action.is_none();
                match self
                    .app_status
                    .as_ref()
                    .map(|status| (status.identity_unlocked, status.root_created))
                {
                    Some((true, _)) => {
                        if ui
                            .add_enabled(idle, egui::Button::new("🔒  Lock"))
                            .on_hover_text("Nothing can be posted as you until you unlock.")
                            .clicked()
                        {
                            self.start_core_action(
                                CoreAction::LockIdentity,
                                AppCommand::LockIdentity,
                            );
                        }
                    }
                    Some((false, true)) => {
                        if ui
                            .add_enabled(idle, egui::Button::new("🔓  Unlock"))
                            .clicked()
                        {
                            self.start_core_action(
                                CoreAction::UnlockIdentity,
                                AppCommand::UnlockIdentity,
                            );
                        }
                    }
                    _ => theme::muted(ui, "Starting…"),
                }
            },
        );
    }

    fn nav_item(&mut self, ui: &mut egui::Ui, view: View, glyph: &str, label: &str, badge: usize) {
        let own = self.me().1;
        let selected = match view {
            View::Channel => self.view == view && self.channel_did.as_deref() == Some(&own),
            View::Media => matches!(self.view, View::Media | View::Watch),
            View::Communities => self.view == view && self.open_community.is_none(),
            _ => self.view == view,
        };
        if theme::nav_row(ui, selected, glyph, label, badge) {
            match view {
                View::Channel => self.open_channel(&own),
                View::Communities => {
                    self.open_community = None;
                    self.shell.open_topic = None;
                    self.view = view;
                }
                _ => {
                    self.shell.to_top = self.view == view;
                    self.view = view;
                }
            }
        }
    }

    pub(super) fn navigation_rail(&mut self, ctx: &egui::Context) {
        let wide = ctx.screen_rect().width() >= WIDE;
        egui::SidePanel::left("navigation")
            .resizable(false)
            .show_separator_line(false)
            .exact_width(if wide { 220.0 } else { 68.0 })
            .frame(
                egui::Frame::new()
                    .fill(theme::BG)
                    .inner_margin(egui::Margin::symmetric(10, 8)),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    let unseen = self.unseen_posts.len();
                    self.nav_item(ui, View::Home, "🏠", "Home", unseen);
                    self.nav_item(ui, View::Shorts, "▶", "Shorts", 0);
                    self.nav_item(ui, View::Media, "🎬", "Videos", 0);
                    self.nav_item(ui, View::Communities, "💬", "Communities", 0);
                    self.nav_item(ui, View::Inbox, "✉", "Messages", 0);
                    self.nav_item(ui, View::People, "👥", "People", 0);
                    self.nav_item(ui, View::Library, "📋", "Library", 0);
                    self.nav_item(ui, View::Channel, "👤", "Your profile", 0);
                    if !wide {
                        ui.add_space(10.0);
                        ui.menu_button("•••", |ui| self.more_items(ui));
                        return;
                    }
                    let joined: Vec<Community> = self
                        .shell
                        .communities
                        .iter()
                        .filter(|community| community.4)
                        .take(8)
                        .cloned()
                        .collect();
                    if !joined.is_empty() {
                        ui.add_space(10.0);
                        ui.separator();
                        theme::muted(ui, "Your communities");
                        for (id, name, ..) in joined {
                            let selected = self.view == View::Communities
                                && self.open_community.as_ref() == Some(&id);
                            if theme::nav_avatar_row(ui, selected, &name, id.as_str()) {
                                self.visit_community(&id, None);
                            }
                        }
                    }
                    ui.add_space(10.0);
                    ui.separator();
                    egui::CollapsingHeader::new("More").show(ui, |ui| self.more_items(ui));
                });
            });
    }

    fn more_items(&mut self, ui: &mut egui::Ui) {
        for (view, glyph, label) in [
            (View::Connections, "🔗", "Connections"),
            (View::Creator, "✏", "Edit profile"),
            (View::Privacy, "🔒", "Privacy"),
            (View::Earnings, "💰", "Earnings"),
            (View::BetaWallet, "💳", "Test wallet"),
            (View::SeedNetwork, "🌐", "Seed network"),
            (View::ResidentAI, "💡", "Resident AI"),
            (View::System, "🖥", "Storage"),
            (View::Diagnostics, "ℹ", "Diagnostics"),
            (View::Updates, "⬆", "Version"),
        ] {
            if theme::nav_row(ui, self.view == view, glyph, label, 0) {
                self.view = view;
                ui.close_menu();
            }
        }
    }

    /// Suggestions beside the reading screens; other screens use the width.
    pub(super) fn discovery_column(&mut self, ctx: &egui::Context) {
        if ctx.screen_rect().width() < 1180.0
            || !matches!(
                self.view,
                View::Home | View::Discover | View::Communities | View::Channel
            )
        {
            return;
        }
        egui::SidePanel::right("discovery_sidebar")
            .resizable(false)
            .show_separator_line(false)
            .exact_width(300.0)
            .frame(
                egui::Frame::new()
                    .fill(theme::BG)
                    .inner_margin(egui::Margin::symmetric(12, 8)),
            )
            .show(ctx, |ui| {
                if self.network_session.is_none() && self.host.is_none() {
                    theme::card_frame().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        theme::section_title(ui, "You're offline");
                        theme::muted(
                            ui,
                            "Mininet has no central server. Connect to a friend's device to see new posts and share yours.",
                        );
                        let saved = !self.connections.peers.is_empty();
                        if ui
                            .add(theme::primary_button(if saved { "Go online" } else { "Connect" }))
                            .clicked()
                        {
                            if saved {
                                self.start_session();
                            } else {
                                self.view = View::Connections;
                            }
                        }
                    });
                    ui.add_space(12.0);
                }
                let people = self.follow_suggestions(4);
                if !people.is_empty() {
                    theme::card_frame().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        theme::section_title(ui, "Who to follow");
                        for (name, did) in people {
                            ui.horizontal(|ui| {
                                if theme::avatar(ui, &name, &did, 34.0)
                                    .interact(egui::Sense::click())
                                    .clicked()
                                {
                                    self.open_channel(&did);
                                }
                                let room = egui::vec2(ui.available_width() - 90.0, 20.0);
                                let left = egui::Layout::left_to_right(egui::Align::Center);
                                ui.allocate_ui_with_layout(room, left, |ui| {
                                    ui.set_min_width(room.x);
                                    ui.add(
                                        egui::Label::new(egui::RichText::new(&name).strong())
                                            .truncate(),
                                    );
                                });
                                if ui.add(theme::secondary_button("Follow")).clicked() {
                                    self.follow_did(&did, &name);
                                }
                            });
                        }
                    });
                    ui.add_space(12.0);
                }
                let other: Vec<Community> = self
                    .shell
                    .communities
                    .iter()
                    .filter(|community| !community.4)
                    .take(4)
                    .cloned()
                    .collect();
                if !other.is_empty() {
                    theme::card_frame().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        theme::section_title(ui, "Communities to explore");
                        for (id, name, ..) in other {
                            if theme::nav_avatar_row(ui, false, &name, id.as_str()) {
                                self.visit_community(&id, None);
                            }
                        }
                    });
                }
            });
    }

    /// Short messages appear over the everyday screens and leave by themselves.
    pub(super) fn toast(&mut self, ctx: &egui::Context) {
        if self.shell.toast.as_ref().map(|(text, _)| text) != Some(&self.notice) {
            self.shell.toast = Some((self.notice.clone(), Instant::now()));
        }
        let Some((text, since)) = self.shell.toast.as_ref() else {
            return;
        };
        let Some(left) = TOAST.checked_sub(since.elapsed()) else {
            return;
        };
        if text.trim().is_empty() || !is_everyday(self.view) {
            return;
        }
        ctx.request_repaint_after(left);
        egui::Area::new(egui::Id::new("toast"))
            .order(egui::Order::Foreground)
            .interactable(false)
            .anchor(egui::Align2::CENTER_BOTTOM, [0.0, -28.0])
            .show(ctx, |ui| {
                egui::Frame::new()
                    .fill(theme::CARD_HOVER)
                    .stroke(egui::Stroke::new(1.0, theme::BORDER))
                    .corner_radius(12.0)
                    .inner_margin(egui::Margin::symmetric(18, 12))
                    .show(ui, |ui| {
                        ui.set_max_width(520.0);
                        ui.label(text);
                    });
            });
    }

    // ----- home ----------------------------------------------------------

    /// A centred column, the width of a comfortable line.
    fn column(
        &mut self,
        ui: &mut egui::Ui,
        width: f32,
        add: impl FnOnce(&mut Self, &mut egui::Ui),
    ) {
        let width = width.min(ui.available_width());
        let margin = (ui.available_width() - width) / 2.0;
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            ui.add_space(margin);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                ui.set_width(width);
                add(self, ui);
            });
        });
    }

    pub(super) fn home(&mut self, ui: &mut egui::Ui) {
        self.column(ui, FEED_WIDTH, |app, ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                let width = ui.available_width() / 2.0;
                for (scope, label) in [
                    (timeline::Scope::Following, "Following"),
                    (timeline::Scope::Everyone, "Everyone"),
                ] {
                    if tab(ui, app.timeline_scope == scope, label, width) {
                        app.timeline_scope = scope;
                    }
                }
            });
            theme::divider(ui);
            let (name, did) = app.me();
            ui.add_space(6.0);
            ui.horizontal_top(|ui| {
                ui.add_space(16.0);
                theme::avatar(ui, &name, &did, 42.0);
                ui.vertical(|ui| {
                    ui.set_width(ui.available_width() - 16.0);
                    if std::mem::take(&mut app.shell.focus_composer) {
                        ui.memory_mut(|memory| memory.request_focus(egui::Id::new(COMPOSER_ID)));
                    }
                    app.composer_body(ui);
                });
            });
            ui.add_space(6.0);
            theme::divider(ui);
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let newest = app.feed_filter != FeedFilter::MostSupported;
                    if ui
                        .add(
                            egui::Button::new(theme::hint(if newest {
                                "Newest first ⬇"
                            } else {
                                "Most liked first ⬇"
                            }))
                            .frame(false),
                        )
                        .on_hover_text("Change the order")
                        .clicked()
                    {
                        app.feed_filter = if newest {
                            FeedFilter::MostSupported
                        } else {
                            FeedFilter::Chronological
                        };
                    }
                });
            });
            app.render_timeline(ui, false);
        });
    }

    /// The box for answering a post, right under it.
    pub(super) fn reply_box(&mut self, ui: &mut egui::Ui, post: &mini_objects::ObjectId) {
        if self.reply_target.as_ref() != Some(post) {
            return;
        }
        egui::Frame::new()
            .inner_margin(egui::Margin {
                left: 56,
                right: 16,
                top: 0,
                bottom: 6,
            })
            .show(ui, |ui| {
                self.comment_box(ui, post, "Post your reply", "Reply")
            });
    }

    /// Text, price notice, and buttons for one comment on `target`.
    fn comment_box(
        &mut self,
        ui: &mut egui::Ui,
        target: &mini_objects::ObjectId,
        hint: &str,
        action: &str,
    ) {
        ui.add(
            egui::TextEdit::multiline(&mut self.reply_text)
                .margin(egui::Margin::symmetric(14, 8))
                .hint_text(theme::hint(hint))
                .desired_rows(2)
                .desired_width(f32::INFINITY),
        );
        if let Some(notice) = self.action_fee_notice(mini_ticket::action_fee::ActionKind::Comment) {
            ui.colored_label(theme::WARN_AMBER, notice);
        }
        ui.horizontal(|ui| {
            let ready = !self.reply_text.trim().is_empty() && self.app_action.is_none();
            if ui
                .add_enabled(ready, theme::primary_button(&self.signing_label(action)))
                .clicked()
            {
                let text = self.reply_text.trim().to_string();
                let draft = CommentDraft::Reply {
                    parent: target.as_str().into(),
                    raw_text: self.reply_text.clone(),
                };
                self.publish_comment_via_core(target, &text, draft);
            }
            if self.reply_target.is_some() && ui.add(theme::secondary_button("Cancel")).clicked() {
                self.reply_target = None;
            }
        });
    }

    // ----- search --------------------------------------------------------

    pub(super) fn discover(&mut self, ui: &mut egui::Ui) {
        self.timeline_scope = timeline::Scope::Everyone;
        let query = self.timeline_query.trim().to_lowercase();
        if query.is_empty() {
            self.column(ui, FEED_WIDTH, |_, ui| {
                ui.heading("Search");
                theme::muted(
                    ui,
                    "Find people, communities, videos and posts on this device.",
                );
            });
            return;
        }
        let people: Vec<(String, String)> = self
            .workspace
            .as_ref()
            .map(Workspace::known_profiles)
            .unwrap_or_default()
            .into_iter()
            .map(|profile| (profile.display_name, profile.human.as_str().to_owned()))
            .filter(|(name, did)| {
                !self.muted.contains(did)
                    && (name.to_lowercase().contains(&query) || did.to_lowercase() == query)
            })
            .take(5)
            .collect();
        let communities: Vec<Community> = self
            .shell
            .communities
            .iter()
            .filter(|community| community.1.to_lowercase().contains(&query))
            .take(5)
            .cloned()
            .collect();
        let videos: Vec<catalog::Entry> = self
            .catalog
            .iter()
            .filter(|entry| entry.matches(&query) && !self.muted.contains(&entry.author_did))
            .take(6)
            .cloned()
            .collect();
        self.column(ui, 860.0, |app, ui| {
            if !people.is_empty() {
                theme::section_title(ui, "People");
                for (name, did) in people {
                    if theme::nav_avatar_row(ui, false, &name, &did) {
                        app.open_channel(&did);
                    }
                }
            }
            if !communities.is_empty() {
                theme::section_title(ui, "Communities");
                for (id, name, ..) in communities {
                    if theme::nav_avatar_row(ui, false, &name, id.as_str()) {
                        app.visit_community(&id, None);
                    }
                }
            }
            if !videos.is_empty() {
                theme::section_title(ui, "Videos, music and photos");
                app.catalog_grid(ui, &videos);
            }
            theme::section_title(ui, "Posts");
            app.render_timeline(ui, false);
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                theme::muted(ui, "These results are what this device holds.");
                if ui
                    .add(theme::secondary_button("🌐  Search connected people"))
                    .clicked()
                {
                    app.catalog_query = app.shell.search.clone();
                    app.view = View::Media;
                    app.start_network_search();
                }
            });
        });
    }

    // ----- playing -------------------------------------------------------

    /// Content type of received media, read from the store once.
    pub(super) fn media_type(&mut self, media: &mini_objects::ObjectId) -> Option<String> {
        if let Some(known) = self.media_types.get(media.as_str()) {
            return Some(known.clone());
        }
        let found = self.workspace.as_ref()?.media_content_type(media).ok()?;
        self.media_types
            .insert(media.as_str().to_owned(), found.clone());
        Some(found)
    }

    fn video_is(&self, media: &mini_objects::ObjectId) -> bool {
        self.video
            .as_ref()
            .is_some_and(|video| &video.media == media)
    }

    /// The sound playing now belongs to the video on screen.
    pub(super) fn sound_is_video(&self) -> bool {
        self.audio
            .as_ref()
            .and_then(player::AudioPlayer::now)
            .is_some_and(|now| self.video_is(&now.media))
    }

    pub(super) fn stop_video(&mut self) {
        if self.sound_is_video() {
            if let Some(audio) = self.audio.as_mut() {
                audio.stop();
            }
        }
        self.video = None;
        self.shell.autoplayed = None;
    }

    fn toggle_video(&mut self) {
        let has_sound = self.sound_is_video();
        let Some(video) = self.video.as_mut() else {
            return;
        };
        video.toggle();
        if let Some(audio) = self.audio.as_ref().filter(|_| has_sound) {
            if audio.is_paused() != video.is_paused() {
                audio.toggle();
            }
        }
    }

    /// Draw a photo, animation or video in `rect`, starting a video the first
    /// time it is shown. Returns false when there is nothing to draw yet.
    fn play_in(
        &mut self,
        ui: &mut egui::Ui,
        rect: egui::Rect,
        card: &timeline::Card,
        media: &mini_objects::ObjectId,
        repeat: bool,
    ) -> bool {
        let Some(content_type) = self.media_type(media) else {
            return false;
        };
        let ctx = ui.ctx().clone();
        let picture = match player::playback_for(&content_type) {
            player::Playback::Image => self
                .media_texture(&ctx, media)
                .map(|texture| (texture.id(), texture.size_vec2())),
            player::Playback::Animation => {
                ctx.request_repaint_after(Duration::from_millis(33));
                self.animation_for(&ctx, media, &content_type)
                    .map(|animation| (animation.current().id(), animation.size))
            }
            player::Playback::Video => {
                let start = self.shell.autoplayed.as_ref() != Some(media);
                let again = repeat
                    && self.video.as_ref().is_some_and(|video| {
                        &video.media == media && video.ended && video.error.is_none()
                    });
                if (start || again)
                    && self
                        .media_info(media)
                        .is_some_and(|(_, _, complete)| complete)
                {
                    self.shell.autoplayed = Some(media.clone());
                    let (title, _) = discussion::split_title(&card.body);
                    self.start_video(media, title.to_owned(), card.author.clone());
                }
                let clock = if self.sound_is_video() {
                    self.audio.as_ref().map(player::AudioPlayer::position)
                } else {
                    None
                };
                let frame = self
                    .video
                    .as_mut()
                    .filter(|video| &video.media == media)
                    .and_then(|video| {
                        video
                            .frame_at(&ctx, clock)
                            .map(|frame| (frame.id(), frame.size_vec2()))
                    });
                frame.or_else(|| {
                    self.thumbnail(&ctx, media, &content_type)
                        .map(|poster| (poster.id(), poster.size_vec2()))
                })
            }
            _ => None,
        };
        let Some((texture, size)) = picture else {
            return false;
        };
        ui.painter().image(
            texture,
            egui::Rect::from_center_size(rect.center(), contain(size, rect.size())),
            WHOLE,
            egui::Color32::WHITE,
        );
        true
    }

    /// Clicks and marks on top of a playing picture.
    fn over_video(&mut self, ui: &egui::Ui, rect: egui::Rect, media: &mini_objects::ObjectId) {
        let clicked = ui
            .interact(rect, ui.id().with("stage"), egui::Sense::click())
            .clicked();
        if !self.video_is(media) {
            return;
        }
        if clicked {
            self.toggle_video();
        }
        let Some(video) = self.video.as_ref() else {
            return;
        };
        if let Some(error) = video.error.as_ref() {
            ui.painter().text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                "This video can't be played here.\nSave a copy from your Library to watch it.",
                egui::FontId::proportional(15.0),
                theme::WARN_AMBER,
            );
            ui.interact(rect, ui.id().with("stage-error"), egui::Sense::hover())
                .on_hover_text(error);
        } else if video.is_paused() {
            play_badge(ui, rect);
        }
        if let Some(probe) = video.probe.as_ref() {
            let share = (video.shown_pts.as_secs_f32() / probe.duration.as_secs_f32().max(0.1))
                .clamp(0.0, 1.0);
            let line = egui::Rect::from_min_max(
                egui::pos2(rect.left(), rect.bottom() - 4.0),
                rect.right_bottom(),
            );
            ui.painter()
                .rect_filled(line, 0.0, egui::Color32::from_white_alpha(50));
            ui.painter().rect_filled(
                egui::Rect::from_min_size(line.min, egui::vec2(line.width() * share, 4.0)),
                0.0,
                theme::LIKE_PINK,
            );
        }
    }

    // ----- shorts --------------------------------------------------------

    pub(super) fn shorts(&mut self, ui: &mut egui::Ui) {
        self.timeline_scope = timeline::Scope::Everyone;
        let cards: Vec<(timeline::Card, mini_objects::ObjectId)> = self
            .media_cards()
            .into_iter()
            .filter_map(|card| {
                let media = card.media.clone()?;
                let kind = player::playback_for(&self.media_type(&media)?);
                matches!(
                    kind,
                    player::Playback::Video | player::Playback::Animation | player::Playback::Image
                )
                .then_some((card, media))
            })
            .collect();
        if cards.is_empty() {
            self.nothing_yet(
                ui,
                "No shorts yet",
                "Clips and photos from people you connect with play here, one after another.",
            );
            return;
        }
        let (mut up, mut down, pause, wheel) = ui.input(|input| {
            (
                input.key_pressed(egui::Key::ArrowUp),
                input.key_pressed(egui::Key::ArrowDown),
                input.key_pressed(egui::Key::Space),
                input.raw_scroll_delta.y,
            )
        });
        let typing = ui.memory(|memory| memory.focused().is_some());
        if typing {
            (up, down) = (false, false);
        }
        let area = ui.available_rect_before_wrap();
        let comments = if self.shell.shorts_comments {
            340.0_f32.min(area.width() * 0.42)
        } else {
            0.0
        };
        let over_clip = ui
            .input(|input| input.pointer.hover_pos())
            .is_some_and(|at| at.x < area.right() - comments);
        if wheel != 0.0
            && over_clip
            && self
                .shell
                .wheel_at
                .is_none_or(|at| at.elapsed() > WHEEL_PAUSE)
        {
            self.shell.wheel_at = Some(Instant::now());
            up |= wheel > 0.0;
            down |= wheel < 0.0;
        }
        let last = cards.len() - 1;
        let before = self.shorts_index.min(last);
        let mut index = before;
        if up {
            index = index.saturating_sub(1);
        }
        if down {
            index = (index + 1).min(last);
        }
        let room = egui::Rect::from_min_max(area.min, area.max - egui::vec2(comments, 0.0));
        let height = room.height() - 8.0;
        let width = (height * 9.0 / 16.0).min(room.width() - 170.0).max(200.0);
        let stage = egui::Rect::from_center_size(room.center(), egui::vec2(width, height));

        // Arrow buttons at the far side, as on the web version of any of these.
        place(
            ui,
            egui::UiBuilder::new().max_rect(egui::Rect::from_center_size(
                egui::pos2(stage.right() + 120.0, stage.center().y),
                egui::vec2(48.0, 130.0),
            )),
            |ui| {
                ui.add_enabled_ui(index > 0, |ui| {
                    if round_action(ui, "⬆", "", "Previous") {
                        index -= 1;
                    }
                });
                ui.add_enabled_ui(index < last, |ui| {
                    if round_action(ui, "⬇", "", "Next") {
                        index += 1;
                    }
                });
            },
        );
        if index != before {
            self.stop_video();
            self.reply_target = None;
        }
        self.shorts_index = index;
        let (card, media) = cards[index].clone();

        ui.painter().rect_filled(stage, 14.0, theme::CARD);
        if !self.play_in(ui, stage, &card, &media, true) {
            ui.painter().text(
                stage.center(),
                egui::Align2::CENTER_CENTER,
                "Still arriving…",
                egui::FontId::proportional(16.0),
                theme::TEXT_SECONDARY,
            );
        }
        if pause && !typing {
            self.toggle_video();
        }
        // The caption gets its own shade so it reads on any picture.
        let shade = egui::Rect::from_min_max(
            egui::pos2(stage.left(), stage.bottom() - 110.0),
            stage.right_bottom(),
        );
        let mut mesh = egui::Mesh::default();
        for (corner, alpha) in [
            (shade.left_top(), 0),
            (shade.right_top(), 0),
            (shade.right_bottom(), 210),
            (shade.left_bottom(), 210),
        ] {
            mesh.colored_vertex(corner, egui::Color32::from_black_alpha(alpha));
        }
        mesh.add_triangle(0, 1, 2);
        mesh.add_triangle(0, 2, 3);
        ui.painter().add(mesh);
        self.over_video(ui, stage, &media);
        place(
            ui,
            egui::UiBuilder::new()
                .max_rect(shade.shrink2(egui::vec2(14.0, 14.0)))
                .layout(egui::Layout::bottom_up(egui::Align::Min)),
            |ui| {
                ui.label(egui::RichText::new(excerpt(&card.body, 120)).color(egui::Color32::WHITE));
                let author = ui.add(
                    egui::Label::new(
                        egui::RichText::new(&card.author)
                            .strong()
                            .size(16.0)
                            .color(egui::Color32::WHITE),
                    )
                    .sense(egui::Sense::click()),
                );
                if author.clicked() {
                    self.open_channel(&card.did);
                }
            },
        );
        place(
            ui,
            egui::UiBuilder::new().max_rect(egui::Rect::from_min_max(
                egui::pos2(stage.right() + 14.0, stage.bottom() - 330.0),
                egui::pos2(stage.right() + 66.0, stage.bottom()),
            )),
            |ui| {
                ui.spacing_mut().item_spacing.y = 6.0;
                if theme::avatar(ui, &card.author, &card.did, 48.0)
                    .interact(egui::Sense::click())
                    .on_hover_text(format!("Open {}", card.author))
                    .clicked()
                {
                    self.open_channel(&card.did);
                }
                ui.spacing_mut().button_padding = egui::vec2(3.0, 3.0);
                if !card.own
                    && !self.follows(&card.did)
                    && ui
                        .add_sized(
                            [48.0, 22.0],
                            egui::Button::new(egui::RichText::new("Follow").small().strong())
                                .fill(theme::LIKE_PINK),
                        )
                        .clicked()
                {
                    self.follow_did(&card.did, &card.author);
                }
                ui.add_space(6.0);
                if round_action(ui, "♥", &card.support_count.to_string(), "Like") {
                    self.set_like_via_core(&card.id, true);
                }
                if round_action(ui, "💬", &card.comment_count.to_string(), "Comments") {
                    self.shell.shorts_comments = !self.shell.shorts_comments;
                }
                if round_action(ui, "🎬", "Open", "Open the full page") {
                    self.open_watch(&card.id);
                }
            },
        );
        if comments > 0.0 {
            let panel = egui::Rect::from_min_max(
                egui::pos2(area.right() - comments + 12.0, area.top()),
                area.max,
            );
            place(ui, egui::UiBuilder::new().max_rect(panel), |ui| {
                ui.horizontal(|ui| {
                    theme::section_title(ui, "Comments");
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add(theme::secondary_button("✖")).clicked() {
                            self.shell.shorts_comments = false;
                        }
                    });
                });
                egui::ScrollArea::vertical()
                    .id_salt(card.id.as_str())
                    .show(ui, |ui| {
                        self.comment_box(ui, &card.id, "Add a comment", "Comment");
                        self.thread(ui, &card.id);
                    });
            });
        }
        ui.allocate_rect(area, egui::Sense::hover());
    }

    fn follows_nobody(&self) -> bool {
        self.workspace
            .as_ref()
            .and_then(|workspace| {
                mini_social::following(&workspace.store, workspace.human.as_ref()?).ok()
            })
            .is_some_and(|people| people.is_empty())
    }

    fn follows(&self, did: &str) -> bool {
        self.workspace
            .as_ref()
            .zip(Did::parse(did).ok())
            .is_some_and(|(workspace, did)| workspace.follows(&did))
    }

    fn nothing_yet(&mut self, ui: &mut egui::Ui, title: &str, text: &str) {
        ui.add_space(80.0);
        ui.vertical_centered(|ui| {
            ui.label(egui::RichText::new("🎬").size(56.0));
            ui.heading(title);
            theme::muted(ui, text);
            ui.add_space(8.0);
            if ui
                .add(theme::primary_button("Post a photo or video"))
                .clicked()
            {
                self.compose_media();
            }
            if ui
                .add(theme::secondary_button("Connect with people"))
                .clicked()
            {
                self.view = View::Connections;
            }
        });
    }

    // ----- videos --------------------------------------------------------

    /// Filters above the video grid.
    pub(super) fn media_filters(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            for (kind, label) in [
                (None, "All"),
                (Some(catalog::Kind::Video), "Videos"),
                (Some(catalog::Kind::Music), "Music"),
                (Some(catalog::Kind::Image), "Photos"),
                (Some(catalog::Kind::Animation), "GIFs"),
                (Some(catalog::Kind::File), "Files"),
            ] {
                if chip(ui, self.catalog_kind == kind, label) {
                    self.catalog_kind = kind;
                }
            }
            ui.add_space(12.0);
            for sort in [
                catalog::Sort::Newest,
                catalog::Sort::MostLiked,
                catalog::Sort::MostDiscussed,
            ] {
                if ui
                    .selectable_label(self.catalog_sort == sort, sort.label())
                    .clicked()
                {
                    self.catalog_sort = sort;
                }
            }
            if !self.catalog_query.trim().is_empty()
                && ui
                    .add(theme::secondary_button(&format!(
                        "✖  {}",
                        excerpt(&self.catalog_query, 24)
                    )))
                    .on_hover_text("Clear the search")
                    .clicked()
            {
                self.catalog_query.clear();
            }
        });
    }

    pub(super) fn watch(&mut self, ui: &mut egui::Ui) {
        self.timeline_scope = timeline::Scope::Everyone;
        let cards = self.media_cards();
        let Some(card) = self
            .watch_target
            .as_ref()
            .and_then(|target| cards.iter().find(|card| &card.id == target))
            .cloned()
            .or_else(|| cards.first().cloned())
        else {
            self.nothing_yet(
                ui,
                "Nothing to watch yet",
                "Videos from people you connect with play here.",
            );
            return;
        };
        if self.watch_target.as_ref() != Some(&card.id) {
            self.watch_target = Some(card.id.clone());
        }
        let next: Vec<timeline::Card> = cards
            .into_iter()
            .filter(|other| other.id != card.id)
            .take(15)
            .collect();
        let whole = ui.available_width();
        if whole < 900.0 {
            self.watch_main(ui, &card);
            self.up_next(ui, &next);
            return;
        }
        let side = (whole * 0.3).clamp(290.0, 400.0);
        ui.horizontal_top(|ui| {
            ui.vertical(|ui| {
                ui.set_width(whole - side - 24.0);
                self.watch_main(ui, &card);
            });
            ui.add_space(4.0);
            ui.vertical(|ui| {
                ui.set_width(side);
                self.up_next(ui, &next);
            });
        });
    }

    fn watch_main(&mut self, ui: &mut egui::Ui, card: &timeline::Card) {
        let media = card.media.clone().expect("media cards only");
        let kind = self
            .media_type(&media)
            .map(|content_type| player::playback_for(&content_type));
        let width = ui.available_width();
        if matches!(
            kind,
            Some(player::Playback::Video | player::Playback::Animation | player::Playback::Image)
        ) {
            let limit = (ui.ctx().screen_rect().height() - 220.0).max(240.0);
            let (rect, _) = ui.allocate_exact_size(
                egui::vec2(width, (width * 9.0 / 16.0).min(limit)),
                egui::Sense::hover(),
            );
            ui.painter().rect_filled(rect, 12.0, theme::CARD);
            if !self.play_in(ui, rect, card, &media, false) {
                ui.painter().text(
                    rect.center(),
                    egui::Align2::CENTER_CENTER,
                    "Still arriving…",
                    egui::FontId::proportional(16.0),
                    theme::TEXT_SECONDARY,
                );
            }
            self.over_video(ui, rect, &media);
            self.watch_controls(ui, card, &media);
        } else {
            self.media_stage(
                ui,
                &media,
                egui::vec2(width, 480.0),
                &card.body,
                &card.author,
            );
        }
        let (title, description) = discussion::split_title(&card.body);
        ui.label(
            egui::RichText::new(if title.is_empty() { "Untitled" } else { title })
                .strong()
                .size(20.0),
        );
        ui.horizontal(|ui| {
            if theme::avatar(ui, &card.author, &card.did, 40.0)
                .interact(egui::Sense::click())
                .clicked()
            {
                self.open_channel(&card.did);
            }
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.label(egui::RichText::new(&card.author).strong());
                theme::muted(ui, &timeline::age(card.timestamp_ms, now_ms()));
            });
            if !card.own
                && !self.follows(&card.did)
                && ui.add(theme::primary_button("Follow")).clicked()
            {
                self.follow_did(&card.did, &card.author);
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add(theme::secondary_button(&format!(
                        "♥  {}",
                        card.support_count
                    )))
                    .on_hover_text("Like")
                    .clicked()
                {
                    self.set_like_via_core(&card.id, true);
                }
            });
        });
        if !description.is_empty() {
            theme::card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(description);
            });
        }
        ui.add_space(8.0);
        theme::section_title(ui, &counted(card.comment_count, "comment"));
        self.comment_box(ui, &card.id, "Add a comment", "Comment");
        self.thread(ui, &card.id);
    }

    fn watch_controls(
        &mut self,
        ui: &mut egui::Ui,
        card: &timeline::Card,
        media: &mini_objects::ObjectId,
    ) {
        if !self.video_is(media) {
            return;
        }
        let (paused, ended, shown, total) = {
            let video = self.video.as_ref().expect("checked above");
            (
                video.is_paused(),
                video.ended,
                video.shown_pts,
                video.probe.as_ref().map(|probe| probe.duration),
            )
        };
        ui.horizontal(|ui| {
            if ended {
                if ui.add(theme::secondary_button("↺  Play again")).clicked() {
                    self.start_video(media, card.body.clone(), card.author.clone());
                }
            } else if ui
                .add(theme::secondary_button(if paused {
                    "▶  Play"
                } else {
                    "⏸  Pause"
                }))
                .clicked()
            {
                self.toggle_video();
            }
            if let Some(total) = total {
                theme::muted(
                    ui,
                    &format!(
                        "{} / {}",
                        player::format_duration(shown),
                        player::format_duration(total)
                    ),
                );
            }
            if self.sound_is_video() {
                if let Some(audio) = self.audio.as_ref() {
                    let mut volume = audio.volume();
                    theme::muted(ui, "Volume");
                    if ui
                        .add(egui::Slider::new(&mut volume, 0.0..=1.5).show_value(false))
                        .changed()
                    {
                        audio.set_volume(volume);
                    }
                }
            } else {
                theme::muted(ui, "No sound");
            }
        });
    }

    fn up_next(&mut self, ui: &mut egui::Ui, next: &[timeline::Card]) {
        if next.is_empty() {
            return;
        }
        theme::section_title(ui, "Up next");
        for other in next {
            let Some(media) = other.media.clone() else {
                continue;
            };
            let content_type = self.media_type(&media);
            let picture = content_type
                .as_ref()
                .and_then(|content_type| self.thumbnail(ui.ctx(), &media, content_type));
            let (rect, response) = ui
                .allocate_exact_size(egui::vec2(ui.available_width(), 84.0), egui::Sense::click());
            if response.hovered() {
                ui.painter().rect_filled(rect, 10.0, theme::CARD);
            }
            let thumb = egui::Rect::from_min_size(rect.min, egui::vec2(148.0, 84.0));
            ui.painter().rect_filled(thumb, 8.0, theme::CARD_HOVER);
            match picture {
                Some(picture) => {
                    ui.painter().image(
                        picture.id(),
                        egui::Rect::from_center_size(
                            thumb.center(),
                            contain(picture.size_vec2(), thumb.size()),
                        ),
                        WHOLE,
                        egui::Color32::WHITE,
                    );
                }
                None => {
                    ui.painter().text(
                        thumb.center(),
                        egui::Align2::CENTER_CENTER,
                        match content_type.as_deref().map(player::playback_for) {
                            Some(player::Playback::Audio) => "♫",
                            _ => "🎬",
                        },
                        egui::FontId::proportional(28.0),
                        theme::TEXT_SECONDARY,
                    );
                }
            }
            let words = egui::Rect::from_min_max(
                egui::pos2(thumb.right() + 10.0, rect.top() + 4.0),
                rect.right_bottom(),
            );
            place(ui, egui::UiBuilder::new().max_rect(words), |ui| {
                ui.spacing_mut().item_spacing.y = 3.0;
                let (title, _) = discussion::split_title(&other.body);
                ui.label(
                    egui::RichText::new(if title.is_empty() {
                        "Untitled".into()
                    } else {
                        excerpt(title, 48)
                    })
                    .strong(),
                );
                theme::muted(ui, &other.author);
                theme::muted(ui, &timeline::age(other.timestamp_ms, now_ms()));
            });
            if response
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .clicked()
            {
                self.stop_video();
                self.open_watch(&other.id);
            }
        }
    }

    // ----- communities ---------------------------------------------------

    fn visit_community(
        &mut self,
        id: &mini_objects::ObjectId,
        topic: Option<mini_objects::ObjectId>,
    ) {
        if self.open_community.as_ref() != Some(id) {
            self.discussion.clear();
            self.discussion_dirty = true;
        }
        self.open_community = Some(id.clone());
        self.discussion_reply_target = topic.clone();
        self.shell.open_topic = topic;
        self.shell.to_top = true;
        self.view = View::Communities;
    }

    /// Discussions from every joined community in one list; from all known
    /// ones until the person has joined any.
    fn read_topics(&mut self) {
        self.shell.topics_order = Some(self.discussion_order);
        let any_joined = self.shell.communities.iter().any(|community| community.4);
        let Some((workspace, viewer)) = self
            .workspace
            .as_ref()
            .and_then(|workspace| Some((workspace, workspace.human.as_ref()?)))
        else {
            self.shell.topics.clear();
            return;
        };
        let mut topics = Vec::new();
        for (id, name, ..) in self
            .shell
            .communities
            .iter()
            .filter(|community| community.4 || !any_joined)
            .take(MAX_JOINED)
        {
            // One unreadable community must not hide the others.
            let nodes = discussion::load(
                &workspace.store,
                id,
                viewer,
                self.discussion_order,
                &|did| self.muted.contains(did),
            )
            .unwrap_or_default();
            topics.extend(nodes.into_iter().map(|node| Topic {
                community: id.clone(),
                community_name: name.clone(),
                node,
            }));
        }
        sort_topics(&mut topics, self.discussion_order);
        topics.truncate(discussion::MAX_THREADS);
        self.shell.topics = topics;
    }

    fn order_chips(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            for (order, label) in [
                (discussion::Order::New, "New"),
                (discussion::Order::Top, "Top"),
            ] {
                if chip(ui, self.discussion_order == order, label) && self.discussion_order != order
                {
                    self.discussion_order = order;
                    self.discussion_dirty = true;
                }
            }
        });
    }

    pub(super) fn communities(&mut self, ui: &mut egui::Ui) {
        self.column(ui, 760.0, |app, ui| match app.open_community.clone() {
            Some(community) => app.community_page(ui, &community),
            None => app.communities_front(ui),
        });
    }

    fn communities_front(&mut self, ui: &mut egui::Ui) {
        ui.heading("Communities");
        self.order_chips(ui);
        ui.add_space(4.0);
        let topics = std::mem::take(&mut self.shell.topics);
        if topics.is_empty() {
            theme::muted(
                ui,
                "No discussions yet. Open a community below and start one.",
            );
        }
        for topic in &topics {
            self.topic_row(
                ui,
                &topic.community,
                Some(&topic.community_name),
                &topic.node,
            );
        }
        // Nothing drawn above replaces the list, only marks it for reading.
        self.shell.topics = topics;
        ui.add_space(14.0);
        theme::section_title(ui, "All communities");
        let communities = self.shell.communities.clone();
        if communities.is_empty() {
            theme::muted(
                ui,
                "None yet. Create the first one, or connect with people to see theirs.",
            );
        }
        for (id, name, about, members, joined) in &communities {
            theme::card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    theme::avatar(ui, name, id.as_str(), 40.0);
                    ui.vertical(|ui| {
                        ui.set_width((ui.available_width() - 180.0).max(120.0));
                        ui.label(egui::RichText::new(name).strong());
                        theme::muted(
                            ui,
                            &if about.is_empty() {
                                counted(*members, "member")
                            } else {
                                format!("{} · {}", counted(*members, "member"), excerpt(about, 80))
                            },
                        );
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add(theme::secondary_button("Open")).clicked() {
                            self.visit_community(id, None);
                        }
                        self.join_button(ui, id, *joined);
                    });
                });
            });
        }
        ui.add_space(8.0);
        egui::CollapsingHeader::new("Create a community").show(ui, |ui| self.new_community(ui));
    }

    fn join_button(&mut self, ui: &mut egui::Ui, id: &mini_objects::ObjectId, joined: bool) {
        let can_join = joined || self.membership_can_join(id);
        let button = match (joined, can_join) {
            (true, _) => theme::secondary_button("Leave"),
            (false, true) => theme::primary_button("Join"),
            (false, false) => theme::secondary_button("Approval required"),
        };
        if ui
            .add_enabled(can_join && self.app_action.is_none(), button)
            .clicked()
        {
            self.set_membership(id, !joined);
        }
    }

    /// One discussion in a list: votes on the left, the rest opens it.
    fn topic_row(
        &mut self,
        ui: &mut egui::Ui,
        community: &mini_objects::ObjectId,
        community_name: Option<&str>,
        node: &discussion::Node,
    ) {
        let (title, body) = discussion::split_title(&node.text);
        ui.push_id(node.id.as_str(), |ui| {
            let frame = theme::card_frame().inner_margin(12.0).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_top(|ui| {
                    self.vote_column(ui, node);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 5.0;
                        ui.set_width(ui.available_width());
                        let age = timeline::age(node.timestamp_ms, now_ms());
                        theme::muted(
                            ui,
                            &match community_name {
                                Some(name) => format!("{name}  ·  {}  ·  {age}", node.author),
                                None => format!("{}  ·  {age}", node.author),
                            },
                        );
                        ui.label(egui::RichText::new(title).strong().size(17.0));
                        if !body.is_empty() {
                            ui.label(
                                egui::RichText::new(excerpt(body, 220))
                                    .color(theme::TEXT_SECONDARY),
                            );
                        }
                        theme::muted(
                            ui,
                            &format!("💬  {}", counted(node.total_replies(), "comment")),
                        );
                    })
                    .response
                })
                .inner
            });
            let words = ui
                .interact(frame.inner.rect, ui.id().with("open"), egui::Sense::click())
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            if words.hovered() {
                ui.painter().rect_stroke(
                    frame.response.rect,
                    14.0,
                    egui::Stroke::new(1.0, theme::TEXT_SECONDARY),
                    egui::StrokeKind::Inside,
                );
            }
            if words.clicked() {
                self.visit_community(community, Some(node.id.clone()));
            }
        });
    }

    pub(super) fn vote_column(&mut self, ui: &mut egui::Ui, node: &discussion::Node) {
        ui.allocate_ui_with_layout(
            egui::vec2(40.0, 84.0),
            egui::Layout::top_down(egui::Align::Center),
            |ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.set_width(40.0);
                if theme::vote_button(ui, "⬆", "Upvote", theme::ACCENT) {
                    self.set_like_via_core(&node.id, true);
                }
                ui.label(egui::RichText::new(node.upvotes.to_string()).strong());
                if theme::vote_button(ui, "⬇", "Downvote", theme::WARN_AMBER) {
                    self.set_downvote_via_core(&node.id, true);
                }
            },
        );
    }

    fn community_page(&mut self, ui: &mut egui::Ui, id: &mini_objects::ObjectId) {
        if self.discussion_dirty {
            self.reload_discussion(id);
        }
        let (name, about, members, joined) = self
            .shell
            .communities
            .iter()
            .find(|community| &community.0 == id)
            .map(|(_, name, about, members, joined)| {
                (name.clone(), about.clone(), *members, *joined)
            })
            .unwrap_or_else(|| ("Community".into(), String::new(), 0, false));
        let topic = self.shell.open_topic.clone();
        if ui
            .add(theme::secondary_button(&if topic.is_some() {
                format!("◀  {name}")
            } else {
                "◀  Communities".into()
            }))
            .clicked()
        {
            self.discussion_reply_target = None;
            if self.shell.open_topic.take().is_none() {
                self.open_community = None;
            }
            return;
        }
        if let Some(topic) = topic {
            let threads = self.discussion.clone();
            match threads.iter().find(|thread| thread.id == topic) {
                Some(thread) => self.discussion_node(ui, thread, 0),
                None => theme::muted(ui, "This discussion is not on this device any more."),
            }
            return;
        }
        // A plain colour band, so that every community looks like itself.
        let (band, _) =
            ui.allocate_exact_size(egui::vec2(ui.available_width(), 64.0), egui::Sense::hover());
        ui.painter().rect_filled(
            band,
            12.0,
            theme::avatar_color(id.as_str()).linear_multiply(0.45),
        );
        ui.horizontal(|ui| {
            theme::avatar(ui, &name, id.as_str(), 56.0);
            ui.vertical(|ui| {
                ui.set_width((ui.available_width() - 160.0).max(120.0));
                ui.label(egui::RichText::new(&name).strong().size(22.0));
                theme::muted(ui, &counted(members, "member"));
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                self.join_button(ui, id, joined);
            });
        });
        if !about.is_empty() {
            ui.label(&about);
        }
        egui::CollapsingHeader::new(egui::RichText::new("✏  Start a discussion").strong())
            .default_open(self.discussion.is_empty())
            .show(ui, |ui| self.new_topic(ui, id));
        self.order_chips(ui);
        if let Some(error) = &self.discussion_error {
            ui.colored_label(theme::WARN_AMBER, format!("Could not load: {error}"));
        }
        if self.discussion.is_empty() {
            theme::muted(ui, "Nothing here yet.");
        }
        for thread in self.discussion.clone() {
            self.topic_row(ui, id, None, &thread);
        }
    }
}

fn sort_topics(topics: &mut [Topic], order: discussion::Order) {
    topics.sort_by(|a, b| {
        let newest = b
            .node
            .timestamp_ms
            .cmp(&a.node.timestamp_ms)
            .then_with(|| b.node.id.as_str().cmp(a.node.id.as_str()));
        match order {
            discussion::Order::New => newest,
            discussion::Order::Top => b.node.upvotes.cmp(&a.node.upvotes).then(newest),
        }
    });
    // The same object can be reached once per community at most.
    debug_assert!({
        let mut seen = HashSet::new();
        topics
            .iter()
            .all(|topic| seen.insert(topic.node.id.as_str()))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_id(text: &str) -> mini_objects::ObjectId {
        use mini_crypto::{encoding, HashAlgorithm, Multihash};
        let hash = Multihash::of(HashAlgorithm::Blake3, text.as_bytes()).to_bytes();
        mini_objects::ObjectId::parse(&encoding::encode(encoding::BASE58BTC, &hash).unwrap())
            .unwrap()
    }

    #[test]
    fn pictures_keep_their_shape_and_fit() {
        let room = egui::vec2(160.0, 90.0);
        assert_eq!(contain(egui::vec2(1600.0, 900.0), room), room);
        assert_eq!(
            contain(egui::vec2(90.0, 160.0), room),
            egui::vec2(50.625, 90.0)
        );
        assert_eq!(contain(egui::vec2(16.0, 9.0), room), room);
    }

    #[test]
    fn short_texts_read_naturally() {
        assert_eq!(counted(0, "comment"), "0 comments");
        assert_eq!(counted(1, "comment"), "1 comment");
        assert_eq!(excerpt("a\n\n b", 10), "a b");
        assert_eq!(excerpt("žluťoučký kůň", 5), "žluťo…");
    }

    #[test]
    fn combined_discussions_follow_the_chosen_order() {
        let topic = |text: &str, upvotes, timestamp_ms| Topic {
            community: test_id("community"),
            community_name: "Test".into(),
            node: discussion::Node {
                id: test_id(text),
                author: String::new(),
                did: String::new(),
                text: text.into(),
                timestamp_ms,
                upvotes,
                own: false,
                replies: Vec::new(),
                truncated: 0,
            },
        };
        let mut topics = vec![topic("old", 9, 1), topic("new", 0, 3), topic("mid", 9, 2)];
        let order = |topics: &[Topic]| {
            topics
                .iter()
                .map(|topic| topic.node.text.clone())
                .collect::<Vec<_>>()
        };
        sort_topics(&mut topics, discussion::Order::New);
        assert_eq!(order(&topics), ["new", "mid", "old"]);
        sort_topics(&mut topics, discussion::Order::Top);
        assert_eq!(order(&topics), ["mid", "old", "new"]);
    }
}
