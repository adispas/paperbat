use crate::icons::*;
use crate::tauri_api::{self, CertSignRequest, CertificateInfo};
use leptos::prelude::*;
use wasm_bindgen::JsCast;

#[derive(Clone, Copy, PartialEq, Eq)]
enum SigMode {
    Draw,
    Type,
    Certificate,
}

#[derive(Clone, Copy)]
struct StrokePoint {
    x: f64,
    y: f64,
}

#[derive(Clone)]
struct DrawStroke {
    points: Vec<StrokePoint>,
    color: String,
    width: f64,
}

#[derive(Clone, Copy)]
struct InkColorDef {
    hex: &'static str,
    name: &'static str,
}

#[derive(Clone, Copy)]
struct TypeStyleDef {
    id: &'static str,
    label: &'static str,
    font_family: &'static str,
    font_style: &'static str,
    font_weight: &'static str,
    base_size: f64,
}

const INK_COLORS: &[InkColorDef] = &[
    InkColorDef {
        hex: "#12266e",
        name: "Deep Navy",
    },
    InkColorDef {
        hex: "#111111",
        name: "Jet Black",
    },
    InkColorDef {
        hex: "#b91c1c",
        name: "Crimson",
    },
    InkColorDef {
        hex: "#0f5132",
        name: "Forest Green",
    },
];

const TYPE_STYLES: &[TypeStyleDef] = &[
    TypeStyleDef {
        id: "script",
        label: "Classic Script",
        font_family: "\"Segoe Script\", \"Brush Script MT\", \"Snell Roundhand\", \"Apple Chancery\", cursive",
        font_style: "normal",
        font_weight: "400",
        base_size: 98.0,
    },
    TypeStyleDef {
        id: "serif",
        label: "Executive Serif",
        font_family: "\"Palatino Linotype\", \"Book Antiqua\", Georgia, \"Times New Roman\", serif",
        font_style: "italic",
        font_weight: "400",
        base_size: 102.0,
    },
    TypeStyleDef {
        id: "calligraphy",
        label: "Modern Ink",
        font_family: "\"Lucida Handwriting\", \"Bradley Hand\", \"Segoe Print\", cursive",
        font_style: "italic",
        font_weight: "600",
        base_size: 90.0,
    },
];

const CANVAS_W: u32 = 960;
const CANVAS_H: u32 = 360;

fn get_2d_ctx(canvas: &web_sys::HtmlCanvasElement) -> Option<web_sys::CanvasRenderingContext2d> {
    canvas
        .get_context("2d")
        .ok()
        .flatten()
        .and_then(|obj| obj.dyn_into::<web_sys::CanvasRenderingContext2d>().ok())
}

fn render_strokes(ctx: &web_sys::CanvasRenderingContext2d, strokes: &[DrawStroke]) {
    ctx.clear_rect(0.0, 0.0, f64::from(CANVAS_W), f64::from(CANVAS_H));
    for stroke in strokes {
        if stroke.points.is_empty() {
            continue;
        }
        ctx.save();
        ctx.set_stroke_style_str(&stroke.color);
        ctx.set_fill_style_str(&stroke.color);
        ctx.set_line_width(stroke.width);
        ctx.set_line_cap("round");
        ctx.set_line_join("round");

        if stroke.points.len() == 1 {
            let p = stroke.points[0];
            ctx.begin_path();
            let _ = ctx.arc(p.x, p.y, stroke.width * 0.5, 0.0, std::f64::consts::TAU);
            ctx.fill();
            ctx.restore();
            continue;
        }

        ctx.begin_path();
        ctx.move_to(stroke.points[0].x, stroke.points[0].y);
        for pair in stroke.points[1..].windows(2) {
            let curr = pair[0];
            let next = pair[1];
            let mid_x = (curr.x + next.x) * 0.5;
            let mid_y = (curr.y + next.y) * 0.5;
            ctx.quadratic_curve_to(curr.x, curr.y, mid_x, mid_y);
        }
        if let Some(last) = stroke.points.last() {
            ctx.line_to(last.x, last.y);
        }
        ctx.stroke();
        ctx.restore();
    }
}

fn pointer_pos(
    canvas: &web_sys::HtmlCanvasElement,
    ev: &web_sys::PointerEvent,
) -> Option<StrokePoint> {
    let rect = canvas.get_bounding_client_rect();
    let w = rect.width();
    let h = rect.height();
    if w <= 0.0 || h <= 0.0 {
        return None;
    }
    let scale_x = f64::from(canvas.width()) / w;
    let scale_y = f64::from(canvas.height()) / h;
    Some(StrokePoint {
        x: (f64::from(ev.client_x()) - rect.left()) * scale_x,
        y: (f64::from(ev.client_y()) - rect.top()) * scale_y,
    })
}

fn find_style(id: &str) -> TypeStyleDef {
    TYPE_STYLES
        .iter()
        .copied()
        .find(|s| s.id == id)
        .unwrap_or(TYPE_STYLES[0])
}

#[component]
pub fn SignatureModal(
    /// Open on the digital-certificate tab instead of the drawing tab
    start_with_certificate: bool,
    on_apply: Callback<String>,
    on_apply_certificate: Callback<CertSignRequest>,
    on_close: Callback<()>,
) -> impl IntoView {
    let draw_canvas_ref = NodeRef::<leptos::html::Canvas>::new();
    let type_canvas_ref = NodeRef::<leptos::html::Canvas>::new();

    let drawing = StoredValue::new(false);
    let strokes = StoredValue::new(Vec::<DrawStroke>::new());

    let (mode, set_mode) = signal(if start_with_certificate {
        SigMode::Certificate
    } else {
        SigMode::Draw
    });
    let (ink_color, set_ink_color) = signal::<&'static str>("#12266e");
    let (stroke_width, set_stroke_width) = signal::<u32>(5);
    let (stroke_count, set_stroke_count) = signal::<usize>(0);

    let (typed_name, set_typed_name) = signal(String::new());
    let (style_id, set_style_id) = signal::<&'static str>("script");

    // Digital certificate tab. `None` while Windows is still being asked.
    let (certs, set_certs) = signal::<Option<Result<Vec<CertificateInfo>, String>>>(None);
    let (chosen, set_chosen) =
        signal(tauri_api::storage_get("paperbat.sign.thumbprint").unwrap_or_default());
    let (reason, set_reason) = signal(String::new());
    let (location, set_location) =
        signal(tauri_api::storage_get("paperbat.sign.location").unwrap_or_default());
    let (romanian, set_romanian) = signal(
        tauri_api::storage_get("paperbat.sign.romanian").map_or_else(
            || {
                web_sys::window()
                    .and_then(|w| w.navigator().language())
                    .is_some_and(|l| l.to_ascii_lowercase().starts_with("ro"))
            },
            |v| v == "1",
        ),
    );
    let load_certs = move || {
        set_certs.set(None);
        wasm_bindgen_futures::spawn_local(async move {
            let found = tauri_api::list_certificates().await;
            if let Ok(list) = &found {
                let usable = |t: &str| list.iter().any(|c| c.is_current && c.thumbprint == t);
                // The dialog may have been closed while Windows was answering
                let Some(current) = chosen.try_get_untracked() else {
                    return;
                };
                if !usable(&current) {
                    let first = list.iter().find(|c| c.is_current);
                    set_chosen.set(first.map(|c| c.thumbprint.clone()).unwrap_or_default());
                }
            }
            let _ = set_certs.try_set(Some(found));
        });
    };
    Effect::new(move |_| {
        if mode.get() == SigMode::Certificate && certs.with_untracked(Option::is_none) {
            load_certs();
        }
    });
    let chosen_cert = move || {
        let id = chosen.get();
        certs.with(|c| {
            c.as_ref()?
                .as_ref()
                .ok()?
                .iter()
                .find(|c| c.is_current && c.thumbprint == id)
                .cloned()
        })
    };

    let redraw_canvas = move || {
        let Some(canvas) = draw_canvas_ref.get() else {
            return;
        };
        let Some(ctx) = get_2d_ctx(&canvas) else {
            return;
        };
        strokes.with_value(|list| render_strokes(&ctx, list));
    };

    // Redraw strokes when switching back to Draw mode
    Effect::new(move |_| {
        if mode.get() == SigMode::Draw {
            redraw_canvas();
        }
    });

    // Escape closes modal
    let key_handle = window_event_listener(leptos::ev::keydown, move |ev| {
        if ev.key() == "Escape" {
            ev.prevent_default();
            on_close.run(());
        }
    });
    on_cleanup(move || key_handle.remove());

    let can_confirm = Signal::derive(move || match mode.get() {
        SigMode::Draw => stroke_count.get() > 0,
        SigMode::Type => !typed_name.get().trim().is_empty(),
        SigMode::Certificate => chosen_cert().is_some(),
    });

    let on_pointer_down = move |ev: web_sys::PointerEvent| {
        let Some(canvas) = draw_canvas_ref.get() else {
            return;
        };
        let _ = canvas.set_pointer_capture(ev.pointer_id());
        let Some(pt) = pointer_pos(&canvas, &ev) else {
            return;
        };
        drawing.set_value(true);
        let new_stroke = DrawStroke {
            points: vec![pt],
            color: ink_color.get_untracked().to_string(),
            width: f64::from(stroke_width.get_untracked()),
        };
        let mut new_len = 0;
        strokes.update_value(|list| {
            list.push(new_stroke);
            new_len = list.len();
        });
        set_stroke_count.set(new_len);
        redraw_canvas();
    };

    let on_pointer_move = move |ev: web_sys::PointerEvent| {
        if !drawing.get_value() {
            return;
        }
        let Some(canvas) = draw_canvas_ref.get() else {
            return;
        };
        let Some(pt) = pointer_pos(&canvas, &ev) else {
            return;
        };
        strokes.update_value(|list| {
            if let Some(current) = list.last_mut() {
                current.points.push(pt);
            }
        });
        redraw_canvas();
    };

    let on_pointer_up = move |_: web_sys::PointerEvent| {
        drawing.set_value(false);
    };

    let undo_last_stroke = move |_| {
        let mut new_len = 0;
        strokes.update_value(|list| {
            list.pop();
            new_len = list.len();
        });
        set_stroke_count.set(new_len);
        redraw_canvas();
    };

    let clear_action = move |_| match mode.get_untracked() {
        SigMode::Draw => {
            strokes.update_value(|list| list.clear());
            set_stroke_count.set(0);
            redraw_canvas();
        }
        SigMode::Type => {
            set_typed_name.set(String::new());
        }
        SigMode::Certificate => {}
    };

    let render_typed_data_url = move || -> Option<String> {
        let text = typed_name.get_untracked().trim().to_string();
        if text.is_empty() {
            return None;
        }
        let canvas = type_canvas_ref.get()?;
        let ctx = get_2d_ctx(&canvas)?;
        let style = find_style(style_id.get_untracked());
        let color = ink_color.get_untracked();

        ctx.clear_rect(0.0, 0.0, f64::from(CANVAS_W), f64::from(CANVAS_H));
        ctx.set_fill_style_str(color);
        ctx.set_text_align("center");
        ctx.set_text_baseline("middle");

        let max_w = f64::from(CANVAS_W - 88);
        let char_count = text.chars().count().max(1) as f64;
        let est_size = (max_w / (char_count * 0.62)).clamp(38.0, style.base_size);
        let font_spec = format!(
            "{} {} {:.0}px {}",
            style.font_style, style.font_weight, est_size, style.font_family
        );
        ctx.set_font(&font_spec);
        let _ = ctx.fill_text_with_max_width(
            &text,
            f64::from(CANVAS_W) * 0.5,
            f64::from(CANVAS_H) * 0.5 + 8.0,
            max_w,
        );
        canvas.to_data_url_with_type("image/png").ok()
    };

    let confirm_action = move || {
        if !can_confirm.get_untracked() {
            return;
        }
        match mode.get_untracked() {
            SigMode::Draw => {
                let Some(canvas) = draw_canvas_ref.get() else {
                    return;
                };
                if let Ok(data_url) = canvas.to_data_url_with_type("image/png") {
                    on_apply.run(data_url);
                    on_close.run(());
                }
            }
            SigMode::Type => {
                if let Some(data_url) = render_typed_data_url() {
                    on_apply.run(data_url);
                    on_close.run(());
                }
            }
            SigMode::Certificate => {
                let Some(certificate) = untrack(chosen_cert) else {
                    return;
                };
                let request = CertSignRequest {
                    reason: reason.get_untracked().trim().to_string(),
                    location: location.get_untracked().trim().to_string(),
                    romanian: romanian.get_untracked(),
                    certificate,
                };
                tauri_api::storage_set("paperbat.sign.thumbprint", &request.certificate.thumbprint);
                tauri_api::storage_set("paperbat.sign.location", &request.location);
                tauri_api::storage_set(
                    "paperbat.sign.romanian",
                    if request.romanian { "1" } else { "0" },
                );
                on_apply_certificate.run(request);
                on_close.run(());
            }
        }
    };

    view! {
        <div class="modal-backdrop" on:click=move |_| on_close.run(())>
            <div
                class="modal"
                role="dialog"
                aria-modal="true"
                aria-label="Create Signature"
                on:click=move |ev| ev.stop_propagation()
            >
                <div class="modal-header">
                    <h3>"Add Signature"</h3>
                    <button
                        type="button"
                        class="mini-btn"
                        on:click=move |_| on_close.run(())
                        aria-label="Close signature modal"
                    >
                        {svg_icon(IC_X, 16, "currentColor")}
                    </button>
                </div>

                <p style="color:var(--text-muted);font-size:12px;line-height:1.45">
                    {move || if mode.get() == SigMode::Certificate {
                        "Sign with your digital certificate. The PIN is entered in your token's own window, never in Paperbat."
                    } else {
                        "Draw with a mouse or stylus, or type your name. This is a picture of a signature, not a digital one."
                    }}
                </p>

                <div class="sig-controls-row">
                    <div class="sig-tabs" role="tablist" aria-label="Signature input mode">
                        <button
                            type="button"
                            role="tab"
                            aria-selected=move || if mode.get() == SigMode::Draw { "true" } else { "false" }
                            class=move || if mode.get() == SigMode::Draw { "sig-tab active" } else { "sig-tab" }
                            on:click=move |_| set_mode.set(SigMode::Draw)
                        >
                            {svg_icon(IC_PEN, 13, "currentColor")}
                            <span>"Draw"</span>
                        </button>
                        <button
                            type="button"
                            role="tab"
                            aria-selected=move || if mode.get() == SigMode::Type { "true" } else { "false" }
                            class=move || if mode.get() == SigMode::Type { "sig-tab active" } else { "sig-tab" }
                            on:click=move |_| set_mode.set(SigMode::Type)
                        >
                            {svg_icon(IC_TYPE, 13, "currentColor")}
                            <span>"Type"</span>
                        </button>
                        <button
                            type="button"
                            role="tab"
                            aria-selected=move || if mode.get() == SigMode::Certificate { "true" } else { "false" }
                            class=move || if mode.get() == SigMode::Certificate { "sig-tab active" } else { "sig-tab" }
                            on:click=move |_| set_mode.set(SigMode::Certificate)
                        >
                            {svg_icon(IC_LOCK, 13, "currentColor")}
                            <span>"Digital certificate"</span>
                        </button>
                    </div>

                    <div
                        class="sig-swatch-group"
                        style=move || if mode.get() == SigMode::Certificate { "display:none" } else { "" }
                    >
                        <span style="font-size:12px;color:var(--text-muted)">"Ink:"</span>
                        {INK_COLORS
                            .iter()
                            .map(|c| {
                                let hex = c.hex;
                                let name = c.name;
                                view! {
                                    <button
                                        type="button"
                                        class=move || if ink_color.get() == hex { "sig-swatch active" } else { "sig-swatch" }
                                        on:click=move |_| set_ink_color.set(hex)
                                        style=format!("background:{hex}")
                                        title=name
                                        aria-label=format!("Ink color {name}")
                                    />
                                }
                            })
                            .collect_view()}
                    </div>
                </div>

                {move || match mode.get() {
                    SigMode::Draw => view! {
                        <div class="sig-controls-row">
                            <label class="sig-thickness-group" for="sig-stroke-slider">
                                <span>"Thickness:"</span>
                                <input
                                    id="sig-stroke-slider"
                                    type="range"
                                    class="sig-slider"
                                    min="2"
                                    max="10"
                                    step="1"
                                    prop:value=move || stroke_width.get().to_string()
                                    on:input=move |ev| {
                                        if let Ok(v) = event_target_value(&ev).parse::<u32>() {
                                            set_stroke_width.set(v);
                                        }
                                    }
                                />
                                <span style="min-width:26px;color:var(--text);font-weight:600;font-size:11.5px">
                                    {move || format!("{}px", stroke_width.get())}
                                </span>
                            </label>

                            <div style="display:flex;gap:6px">
                                <button
                                    type="button"
                                    class="btn btn-sm btn-square"
                                    disabled=move || stroke_count.get() == 0
                                    on:click=undo_last_stroke
                                >
                                    {svg_icon(IC_UNDO, 13, "currentColor")}
                                    <span>"Undo"</span>
                                </button>
                                <button
                                    type="button"
                                    class="btn btn-sm btn-square"
                                    disabled=move || stroke_count.get() == 0
                                    on:click=clear_action
                                >
                                    {svg_icon(IC_TRASH, 13, "currentColor")}
                                    <span>"Clear"</span>
                                </button>
                            </div>
                        </div>

                        <div class="sig-canvas-wrap">
                            <span class="sig-baseline-x" aria-hidden="true">"×"</span>
                            <div class="sig-baseline" aria-hidden="true" />
                            <canvas
                                node_ref=draw_canvas_ref
                                width=CANVAS_W
                                height=CANVAS_H
                                class="sig-canvas"
                                on:pointerdown=on_pointer_down
                                on:pointermove=on_pointer_move
                                on:pointerup=on_pointer_up
                                on:pointerleave=on_pointer_up
                                on:pointercancel=on_pointer_up
                            />
                        </div>
                    }
                    .into_any(),
                    SigMode::Type => view! {
                        <div>
                            <input
                                type="text"
                                class="input"
                                autofocus=true
                                prop:value=move || typed_name.get()
                                on:input=move |ev| set_typed_name.set(event_target_value(&ev))
                                placeholder="Type your full name (e.g. Alex Morgan)…"
                                on:keydown=move |ev| {
                                    if ev.key() == "Enter" && can_confirm.get_untracked() {
                                        ev.prevent_default();
                                        confirm_action();
                                    }
                                }
                            />
                        </div>

                        <div class="sig-style-grid" role="radiogroup" aria-label="Signature font style">
                            {TYPE_STYLES
                                .iter()
                                .map(|st| {
                                    let sid = st.id;
                                    let label = st.label;
                                    let family = st.font_family;
                                    let fstyle = st.font_style;
                                    let fweight = st.font_weight;
                                    view! {
                                        <button
                                            type="button"
                                            role="radio"
                                            aria-checked=move || if style_id.get() == sid { "true" } else { "false" }
                                            class=move || if style_id.get() == sid { "sig-style-btn active" } else { "sig-style-btn" }
                                            on:click=move |_| set_style_id.set(sid)
                                        >
                                            <span
                                                class="sig-style-sample"
                                                style=move || {
                                                    format!(
                                                        "font-family:{family};font-style:{fstyle};font-weight:{fweight};color:{}",
                                                        ink_color.get()
                                                    )
                                                }
                                            >
                                                {move || {
                                                    let t = typed_name.get();
                                                    let trimmed = t.trim();
                                                    if trimmed.is_empty() {
                                                        "Alex Morgan".to_string()
                                                    } else {
                                                        trimmed.to_string()
                                                    }
                                                }}
                                            </span>
                                            <span class="sig-style-label">{label}</span>
                                        </button>
                                    }
                                })
                                .collect_view()}
                        </div>

                        <div class="sig-type-preview">
                            <span class="sig-baseline-x" aria-hidden="true">"×"</span>
                            <div class="sig-baseline" aria-hidden="true" />
                            <span
                                class="sig-type-preview-text"
                                style=move || {
                                    let st = find_style(style_id.get());
                                    let has_text = !typed_name.get().trim().is_empty();
                                    let col = if has_text { ink_color.get() } else { "#cbd5e1" };
                                    format!(
                                        "font-family:{};font-style:{};font-weight:{};font-size:44px;color:{col}",
                                        st.font_family, st.font_style, st.font_weight
                                    )
                                }
                            >
                                {move || {
                                    let t = typed_name.get();
                                    let trimmed = t.trim();
                                    if trimmed.is_empty() {
                                        "Your signature preview".to_string()
                                    } else {
                                        trimmed.to_string()
                                    }
                                }}
                            </span>
                        </div>

                        // Offscreen transparent canvas used to render crisp PNG
                        <canvas
                            node_ref=type_canvas_ref
                            width=CANVAS_W
                            height=CANVAS_H
                            style="display:none"
                        />
                    }
                    .into_any(),
                    SigMode::Certificate => view! {
                        <div class="cert-list" role="radiogroup" aria-label="Signing certificate">
                            {move || match certs.get() {
                                None => view! { <p class="cert-note">"Looking for certificates…"</p> }.into_any(),
                                Some(Err(err)) => view! { <p class="cert-note cert-error">{err}</p> }.into_any(),
                                Some(Ok(list)) if list.is_empty() => view! {
                                    <p class="cert-note">
                                        "No signing certificate found. Plug in your token, check that its driver (for example SafeNet) is installed, then click Refresh."
                                    </p>
                                }.into_any(),
                                Some(Ok(list)) => list.into_iter().map(|c| {
                                    let id = c.thumbprint.clone();
                                    let id_checked = c.thumbprint.clone();
                                    let id_class = c.thumbprint.clone();
                                    view! {
                                        <button
                                            type="button"
                                            role="radio"
                                            disabled=!c.is_current
                                            aria-checked=move || if chosen.get() == id_checked { "true" } else { "false" }
                                            class=move || if chosen.get() == id_class { "cert-row active" } else { "cert-row" }
                                            on:click=move |_| set_chosen.set(id.clone())
                                        >
                                            <strong>{c.subject}</strong>
                                            <span>
                                                {format!(
                                                    "{} · valid {} to {}{}",
                                                    c.issuer,
                                                    c.valid_from,
                                                    c.valid_until,
                                                    if c.is_current { "" } else { " · not valid today" }
                                                )}
                                            </span>
                                            {c.is_qualified.then(|| view! { <em>"EU qualified"</em> })}
                                        </button>
                                    }
                                }).collect_view().into_any(),
                            }}
                        </div>
                        <div class="cert-fields">
                            <input
                                type="text"
                                class="input"
                                aria-label="Reason (optional)"
                                placeholder="Reason (optional)"
                                prop:value=move || reason.get()
                                on:input=move |ev| set_reason.set(event_target_value(&ev))
                            />
                            <input
                                type="text"
                                class="input"
                                aria-label="Location (optional)"
                                placeholder="Location (optional)"
                                prop:value=move || location.get()
                                on:input=move |ev| set_location.set(event_target_value(&ev))
                            />
                        </div>
                        <label class="cert-check">
                            <input
                                type="checkbox"
                                prop:checked=move || romanian.get()
                                on:change=move |ev| set_romanian.set(event_target_checked(&ev))
                            />
                            "Signature text in Romanian (Semnat digital de…)"
                        </label>
                    }
                    .into_any(),
                }}

                <div class="modal-actions">
                    <Show when=move || mode.get() == SigMode::Certificate>
                        <button
                            type="button"
                            class="btn"
                            disabled=move || certs.with(Option::is_none)
                            on:click=move |_| load_certs()
                        >
                            "Refresh"
                        </button>
                    </Show>
                    <Show when=move || mode.get() == SigMode::Type>
                        <button
                            type="button"
                            class="btn"
                            disabled=move || typed_name.get().is_empty()
                            on:click=clear_action
                        >
                            "Clear"
                        </button>
                    </Show>
                    <button
                        type="button"
                        class="btn"
                        on:click=move |_| on_close.run(())
                    >
                        "Cancel"
                    </button>
                    <button
                        type="button"
                        class="btn btn-primary"
                        disabled=move || !can_confirm.get()
                        on:click=move |_| confirm_action()
                    >
                        "Place on Page"
                    </button>
                </div>
            </div>
        </div>
    }
}
