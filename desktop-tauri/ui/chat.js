import { button, call, confirm, copy, dialog, h, other, page, put, run, say, size, when } from "./core.js";
import { leaveGroup } from "./groups.js";

const PAGE = 50;
const drafts = new Map();
const STATUS = { Pending: "en cola", Sent: "enviado", Delivered: "entregado", Read: "leído", Expired: "no entregado", Received: null };

export const isGroup = (c) => c.peer === null;

/** Frase de un aviso. `by`, quien lo hizo; `to`, a quién. */
export function notice(n, me) {
  const by = n.actor?.id === me, to = n.subject?.id === me;
  const a = other(n.actor?.name ?? "Alguien"), s = other(n.subject?.name ?? "alguien");
  const did = (you, they) => by ? [`${you[0]} a `, s, you[1] ?? ""] : to ? [a, ` te ${they[0]}${they[1] ?? ""}`] : [a, ` ${they[0]}${they[1] ?? ""} a `, s];
  switch (n.kind) {
    case "DeviceAdded": return [a, " añadió un dispositivo"];
    case "DeviceRemoved": return [a, " quitó un dispositivo"];
    case "GroupCreated": return by ? ["Creaste el grupo"] : [a, " creó el grupo"];
    case "MemberAdded": return did(["Añadiste"], ["añadió"]);
    case "MemberRemoved": return to ? [a, " te quitó del grupo"] : did(["Quitaste"], ["quitó"]);
    case "MemberLeft": return [a, " salió del grupo"];
    case "AdminAdded": return did(["Nombraste administrador"], ["nombró administrador"]);
    case "AdminRemoved": return did(["Quitaste como administrador"], ["quitó como administrador"]);
    case "GroupRenamed": return [...(by ? ["Cambiaste"] : [a, " cambió"]), " el nombre a «", other(n.title ?? ""), "»"];
    case "GroupRestarted": return by ? ["Reiniciaste el grupo"] : [a, " reinició el grupo"];
    default: return ["Hubo un cambio"];
  }
}

/** Convierte las direcciones web en botones; el resto queda como texto. */
export function linkify(text) {
  const out = [];
  let at = 0;
  for (const m of text.matchAll(/\bhttps?:\/\/[^\s<>"'«»]+/gi)) {
    const raw = m[0].replace(/[.,;:!?)\]}]+$/, "");
    let url;
    try { url = new URL(raw); } catch { continue; }
    if (url.username || url.password) continue;
    out.push(text.slice(at, m.index), h("button", { type: "button", class: "link", onclick: () => follow(url.href) }, raw));
    at = m.index + raw.length;
  }
  out.push(text.slice(at));
  return out;
}
async function follow(url) {
  // Se muestra la dirección real: las letras que imitan a otras salen a la vista.
  const ok = await dialog("¿Abrir en el navegador?", (close) => [
    h("p", { class: "mono" }, url), h("p", null, "El sitio sabrá tu dirección IP. Ábrelo solo si confías en él."),
    h("div", { class: "actions" }, h("button", { type: "button", onclick: () => close(false) }, "Cancelar"), h("button", { type: "button", class: "main", onclick: () => close(true) }, "Abrir")),
  ]);
  if (ok) await run(() => call("open_link", { url }));
}

async function view(m) {
  const url = URL.createObjectURL(new Blob([await call("view_image", { id: m.id })]));
  await dialog(m.file.name, (close) => [
    h("img", { src: url, alt: `Imagen: ${m.file.name}` }),
    h("div", { class: "actions" }, button("Guardar en…", () => save(m)), h("button", { type: "button", class: "main", autofocus: true, onclick: () => close() }, "Cerrar")),
  ], "viewer");
  URL.revokeObjectURL(url);
}
const save = async (m) => { if (await call("save_file", { id: m.id })) say("Guardado sin cifrar"); };
const download = (m) => call("download_file", { id: m.id });

function fileState(f) {
  if (f.stalled && (f.state === "Uploading" || f.state === "Downloading")) return "no se puede ahora; se reintentará";
  return {
    Uploading: `subiendo ${f.progress} %`, Downloading: `descargando ${f.progress} %`, Remote: "sin descargar",
    Requested: "caducó; se pidió de nuevo", Missing: "no disponible", Ready: null,
  }[f.state];
}

function menu(anchor, entries) {
  document.querySelector(".menu")?.remove();
  const close = (back) => { m.remove(); removeEventListener("pointerdown", away, true); if (back) anchor.focus(); };
  const away = (e) => { if (!m.contains(e.target)) close(false); };
  const m = h("div", { class: "menu", role: "menu", onkeydown: (e) => {
    const all = [...m.children], i = all.indexOf(document.activeElement);
    if (e.key === "Escape") close(true);
    else if (e.key === "ArrowDown") all[(i + 1) % all.length].focus();
    else if (e.key === "ArrowUp") all[(i - 1 + all.length) % all.length].focus();
    else return;
    e.preventDefault();
  } }, entries.map(([label, action]) => h("button", { type: "button", role: "menuitem", onclick: () => { close(true); run(action); } }, label)));
  document.body.append(m);
  const r = anchor.getBoundingClientRect();
  m.style.left = `${Math.max(8, Math.min(r.right - m.offsetWidth, innerWidth - m.offsetWidth - 8))}px`;
  m.style.top = `${r.bottom + m.offsetHeight + 8 > innerHeight ? Math.max(8, r.top - m.offsetHeight) : r.bottom}px`;
  addEventListener("pointerdown", away, true);
  m.firstChild.focus();
}

export function chat(root, nav, first, me) {
  let conv = first, limit = PAGE, list = [], editing = null, footer = null, closed = false;
  const id = first.id, group = isGroup(first);
  const drawn = new Map();
  const log = h("div", { class: "log", role: "log", tabIndex: 0, "aria-label": "Mensajes" });
  const title = h("h1"), side = h("div"), foot = h("footer");
  const text = h("textarea", { rows: 1, placeholder: "Mensaje", "aria-label": "Mensaje", value: drafts.get(id) ?? "", oninput: grow, onkeydown: (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); send.click(); }
    if (e.key === "Escape" && editing) stopEditing();
  } });
  const send = button("Enviar", submit, { class: "main" });
  const stop = h("button", { type: "button", onclick: stopEditing }, "Cancelar");
  const attach = button("Adjuntar", async () => offer(await call("pick_files")));
  const composer = h("div", { class: "composer" }, attach, stop, text, send);
  put(root, h("section", { class: "chat" }, h("header", null, title, side), log, foot));

  function grow() {
    if (!editing) drafts.set(id, text.value);
    text.style.height = "auto";
    text.style.height = `${Math.min(text.scrollHeight, 160)}px`;
  }
  function setEditing(m) {
    editing = m?.id ?? null;
    text.value = m ? m.text : drafts.get(id) ?? "";
    send.textContent = m ? "Guardar" : "Enviar";
    stop.hidden = !m;
    attach.hidden = !!m;
    grow();
    text.focus();
  }
  function stopEditing() { setEditing(null); }
  async function submit() {
    const t = text.value.trim();
    if (!t) return;
    if (editing) {
      await call("edit_message", { conv: id, id: editing, text: t });
      setEditing(null);
    } else {
      await call("send_text", { conv: id, text: t });
      drafts.delete(id);
      text.value = "";
      grow();
    }
    text.focus();
  }

  /** Pide confirmación de cada archivo elegido o soltado. */
  async function offer(files) {
    for (const f of files) {
      const how = !canWrite() ? null : await dialog(f.photo ? "¿Enviar esta imagen?" : "¿Enviar este archivo?", (close) => [
        f.preview && h("img", { src: f.preview, alt: "Vista previa", class: "preview" }),
        h("p", null, f.name, " · ", size(f.size)),
        f.photo ? h("p", { class: "note" }, "«Enviar foto» quita la ubicación, la fecha y otros datos ocultos. «Enviar original» no cambia nada.")
          : h("p", { class: "note" }, "Se envía tal cual. Puede contener datos ocultos, como su autor."),
        h("div", { class: "actions" },
          h("button", { type: "button", onclick: () => close(null) }, "Cancelar"),
          h("button", { type: "button", class: f.photo ? "" : "main", onclick: () => close("raw") }, f.photo ? "Enviar original" : "Enviar"),
          f.photo && h("button", { type: "button", class: "main", autofocus: true, onclick: () => close("clean") }, "Enviar foto")),
      ]);
      if (how) await run(() => call("send_file", { conv: id, id: f.id, clean: how === "clean" }));
      else await call("discard_file", { id: f.id });
    }
  }

  const canWrite = () => !nav.revoked && !conv.left && conv.contact === "Accepted" && !conv.rejoining && conv.usable;
  /** El pie solo se rehace si cambia: así no se pierde lo que se está escribiendo. */
  function drawFooter() {
    const accept = () => call("accept_contact", { conv: id });
    const kind = nav.revoked ? "revoked" : conv.left ? "left" : conv.contact !== "Accepted" ? conv.contact : conv.rejoining ? "rejoining" : conv.usable ? "ok" : "unusable";
    if (kind === footer) return;
    footer = kind;
    switch (kind) {
      case "revoked": put(foot, h("p", null, "Este dispositivo fue desvinculado de tu cuenta. Puedes leer lo que ya tenía, pero no recibirá ni enviará mensajes.")); break;
      case "left": put(foot, h("p", null, "Ya no estás en este grupo")); break;
      case "Requested": put(foot,
        h("p", null, group ? "Te han añadido a este grupo. Nadie sabrá que leíste sus mensajes hasta que aceptes." : [other(conv.name), " quiere hablar contigo. No sabrá que leíste sus mensajes hasta que aceptes."]),
        h("div", { class: "actions" }, group ? button("Salir del grupo", () => leaveGroup(id)) : button("Bloquear", block), button("Aceptar", accept, { class: "main" }))); break;
      case "Blocked": put(foot, h("p", null, "Has bloqueado a este contacto."), button("Desbloquear", accept)); break;
      case "rejoining": put(foot, h("p", null, group ? "Esperando a que alguien del grupo se conecte para seguir en este dispositivo." : ["Esperando a que ", other(conv.name), " se conecte para seguir la conversación en este dispositivo."])); break;
      case "unusable": put(foot, h("p", null, group ? "El grupo dejó de funcionar. Quien lo administra puede reiniciarlo." : "Esta conversación necesita una invitación nueva.")); break;
      default: put(foot, composer); setEditing(null);
    }
  }
  async function block() {
    if (await confirm("¿Bloquear?", "Dejarás de recibir sus mensajes. No se le avisará.", "Bloquear")) await call("block_contact", { conv: id });
  }
  async function verify() {
    const code = await call("safety_code", { conv: id });
    const rows = code.split(" ").reduce((r, w, i) => (i % 3 ? r[r.length - 1].push(w) : r.push([w]), r), []);
    const next = await dialog("Verificar identidad", (close) => [
      h("p", null, "Comparad estos números en persona o por llamada. Si coinciden, nadie está en medio."),
      h("p", { class: "mono code" }, rows.map((r) => r.join("  ")).join("\n")),
      h("div", { class: "actions" },
        conv.contact === "Accepted" && h("button", { type: "button", class: "danger", onclick: () => close("block") }, "Bloquear"),
        h("button", { type: "button", autofocus: true, onclick: () => close() }, "Cancelar"),
        h("button", { type: "button", class: "main", onclick: () => close("toggle") }, conv.verified ? "Quitar la verificación" : "Coinciden")),
    ]);
    if (next === "block") await block();
    if (next === "toggle") await call("mark_verified", { conv: id, on: !conv.verified });
  }
  async function info(m) {
    const all = await call("receipts", { id: m.id });
    await dialog("Quién lo ha recibido", (close) => [
      all.length ? h("ul", { class: "rows" }, all.map((r) => h("li", null, h("span", null, other(r.person.name)), h("small", null, r.read ? "leído" : r.at ? `entregado · ${when(r.at)}` : "aún no"))))
        : h("p", null, "No había nadie más en el grupo."),
      h("div", { class: "actions" }, h("button", { type: "button", class: "main", onclick: () => close() }, "Cerrar")),
    ]);
  }

  function entries(m) {
    const out = [], f = m.file, open = conv.contact === "Accepted" && !nav.revoked && !conv.left;
    if (f) {
      if (open && (f.state === "Remote" || f.state === "Missing")) out.push(["Descargar", () => download(m)]);
      if (f.state === "Ready" && f.image) out.push(["Ver", () => view(m)]);
      if (f.state === "Ready") out.push(["Guardar en…", () => save(m)]);
    } else if (m.text !== null) out.push(["Copiar", () => copy(m.text)]);
    if (m.own && group) out.push(["Quién lo ha recibido", () => info(m)]);
    if (m.own && open && (f || m.text !== null)) {
      if (m.status === "Expired") out.push(["Reenviar", () => call("resend", { id: m.id })]);
      if (!f) out.push(["Editar", async () => setEditing(m)]);
      out.push(["Eliminar", async () => {
        const who = group ? "los demás equipos" : "el otro equipo";
        if (await confirm("¿Eliminar este mensaje?", `Se pedirá borrarlo también en ${who}. No es posible garantizarlo.`, "Eliminar")) await call("delete_message", { conv: id, id: m.id });
      }]);
    }
    return out;
  }
  function draw(m) {
    if (m.notice) return h("p", { class: "notice" }, notice(m.notice, me));
    const f = m.file;
    let content;
    if (f) {
      const act = f.state === "Ready" ? (f.image ? () => view(m) : () => save(m)) : f.state === "Remote" || f.state === "Missing" ? () => download(m) : null;
      const inner = [f.thumbnail && h("img", { src: f.thumbnail, alt: "", draggable: false }), h("span", null, other(f.name)), h("small", null, [size(f.size), fileState(f)].filter(Boolean).join(" · "))];
      content = act ? h("button", { type: "button", class: "file", onclick: () => run(act) }, inner) : h("div", { class: "file" }, inner);
    } else content = m.text === null ? h("em", null, "Mensaje eliminado") : h("p", { class: "text", dir: "auto" }, linkify(m.text));
    const more = entries(m);
    const el = h("article", { class: m.own ? "own" : "" },
      group && m.author && h("strong", null, other(m.author.name)), content,
      h("small", { class: "meta" }, [when(m.at), m.edited && "editado", STATUS[m.status]].filter(Boolean).join(" · ")),
      more.length > 0 && h("button", { type: "button", class: "more", "aria-label": "Opciones del mensaje", "aria-haspopup": "menu", onclick: (e) => menu(e.currentTarget, entries(m)) }, "⋯"));
    if (more.length) el.addEventListener("contextmenu", (e) => { e.preventDefault(); menu(el.querySelector(".more"), entries(m)); });
    return el;
  }

  function render() {
    const bottom = log.scrollHeight - log.scrollTop - log.clientHeight < 40;
    const height = log.scrollHeight, top = log.scrollTop, oldest = log.firstElementChild;
    const seen = new Set();
    const nodes = [...list].reverse().map((m) => {
      seen.add(m.id);
      const key = JSON.stringify([m, conv.contact, conv.left, nav.revoked]);
      let d = drawn.get(m.id);
      if (d?.key !== key) drawn.set(m.id, d = { key, el: draw(m) });
      return d.el;
    });
    for (const k of drawn.keys()) if (!seen.has(k)) drawn.delete(k);
    // Mover solo lo necesario conserva el foco y la selección.
    nodes.forEach((n, i) => { if (log.children[i] !== n) log.insertBefore(n, log.children[i] ?? null); });
    while (log.children.length > nodes.length) log.lastElementChild.remove();
    if (bottom) log.scrollTop = log.scrollHeight;
    else if (oldest && log.firstElementChild !== oldest) log.scrollTop = top + log.scrollHeight - height;
  }

  let loading = false, again = false;
  async function load() {
    if (loading) { again = true; return; }
    loading = true;
    do {
      again = false;
      try { list = await call("messages", { conv: id, limit }); } catch { break; }
      if (closed) return;
      render();
      read();
    } while (again);
    loading = false;
  }
  log.addEventListener("scroll", () => {
    if (log.scrollTop < 200 && list.length >= limit) { limit += PAGE; load(); }
  });
  // Las miniaturas cambian la altura al cargarse.
  log.addEventListener("load", () => { if (log.scrollHeight - log.scrollTop - log.clientHeight < 400) log.scrollTop = log.scrollHeight; }, true);

  /** Solo se marca como leído lo que de verdad está a la vista. */
  function read() {
    if (document.hasFocus() && !document.hidden && conv.contact === "Accepted" && conv.unread > 0) call("mark_read", { conv: id }).catch(() => {});
  }
  addEventListener("focus", read);

  function update(c) {
    conv = c;
    put(title, other(c.name));
    put(side, group ? h("button", { type: "button", onclick: () => nav.group(id) }, "Miembros")
      : button(c.verified ? "Identidad verificada" : "Verificar identidad", verify));
    drawFooter();
    render();
    read();
  }
  update(first);
  load();
  call("visible", { conv: id });
  return {
    conv: id, update, drop: offer,
    change: (c) => (c.kind === "All" || (c.kind === "Messages" && c.conv === id)) && load(),
    close: () => { closed = true; removeEventListener("focus", read); call("visible", { conv: null }); },
  };
}
