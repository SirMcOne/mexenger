import { button, call, copy, field, form, h, listen, other, page, put, run, say, explain } from "./core.js";
import { chat, isGroup } from "./chat.js";
import { groupInfo, newGroup } from "./groups.js";
import { backup, devices, settings } from "./settings.js";
import { linking, locked, recovering, setup, unreadable } from "./setup.js";

const root = document.getElementById("app");
let phase = null, home = null, stop = null;

function invite(at, nav) {
  const place = h("div");
  put(at, page("Invitar a alguien", nav.home,
    h("p", null, "Sirve una vez y caduca en 7 días. Envíala por un canal en el que confíes: quien la abra podrá escribirte."), place));
  const make = button("Crear invitación", async () => {
    const uri = await call("create_invite");
    const text = field("Invitación", { tag: "textarea", rows: 5, readOnly: true, value: uri });
    put(place, text, button("Copiar la invitación", () => copy(uri), { class: "main" }));
    text.input.select();
  }, { class: "main" });
  put(place, make);
}
function accept(at, nav, uri = "") {
  const text = field("Pega aquí la invitación", { tag: "textarea", rows: 5, required: true, value: uri });
  put(at, page("Aceptar una invitación", nav.home, form([text], "Aceptar", async () => nav.open(await call("accept_invite", { uri: text.input.value })))));
  text.input.focus();
}

function summary(c) {
  if (c.left) return "Ya no estás en este grupo";
  if (c.contact === "Requested") return isGroup(c) ? "Te han añadido a este grupo" : "Solicitud";
  if (c.contact === "Blocked") return "Bloqueado";
  return c.text ?? (c.file ? `📎 ${c.file}` : "");
}

function start(me, revoked) {
  let chats = [], view = null, current = null;
  const side = h("nav", { "aria-label": "Conversaciones" }), pane = h("main");
  const list = h("ul"), empty = h("p", { class: "note" });
  const go = (make, ...args) => {
    view?.close?.();
    put(pane);
    current = null;
    view = make(pane, nav, ...args) ?? null;
    mark();
  };
  const nav = {
    revoked,
    chats: () => chats,
    home: () => go((at) => put(at, h("p", { class: "blank" }, chats.length ? "Elige una conversación" : "Invita a alguien o acepta una invitación para empezar."))),
    open: async (id) => {
      let c = chats.find((c) => c.id === id);
      if (!c) c = (await load()).find((c) => c.id === id);
      if (!c) return nav.home();
      go((at, nav) => chat(at, nav, c, me));
      current = id;
      mark();
    },
    group: (id) => go(groupInfo, id),
    settings: () => go(settings), devices: () => go(devices), backup: () => go(backup),
    accept: (uri) => go(accept, uri),
  };
  const mark = () => { for (const b of list.querySelectorAll("button")) b.ariaCurrent = b.dataset.id === current ? "true" : null; };

  put(side,
    h("header", null, h("strong", null, "mexenger"), h("button", { type: "button", onclick: nav.settings }, "Ajustes")),
    revoked ? h("p", { class: "error" }, "Este dispositivo fue desvinculado de tu cuenta. Puedes leer lo que ya tenía, pero no recibirá ni enviará mensajes.")
      : h("div", { class: "new" },
        h("button", { type: "button", class: "main", onclick: () => go(invite) }, "Invitar a alguien"),
        h("button", { type: "button", onclick: () => nav.accept() }, "Aceptar una invitación"),
        h("button", { type: "button", onclick: () => go(newGroup) }, "Nuevo grupo")),
    empty, list);
  put(root, h("div", { class: "home" }, side, pane));

  let before = "";
  async function load() {
    chats = await call("chats");
    const now = JSON.stringify(chats);
    if (now === before) return chats;
    before = now;
    const focused = document.activeElement?.closest?.("nav li")?.firstChild.dataset.id;
    empty.textContent = chats.length ? "" : "Todavía no hay conversaciones.";
    put(list, chats.map((c) => {
      const b = h("button", { type: "button", onclick: () => nav.open(c.id) },
        h("span", { class: "name" }, other(c.name)), h("span", { class: "last" }, other(summary(c))),
        c.unread > 0 && h("span", { class: "unread", "aria-label": `${c.unread} sin leer` }, String(c.unread)));
      b.dataset.id = c.id;
      return h("li", null, b);
    }));
    if (focused) list.querySelector(`[data-id="${focused}"]`)?.focus();
    mark();
    const c = chats.find((c) => c.id === current);
    if (c) view?.update?.(c);
    return chats;
  }
  let queued = false;
  const refresh = () => {
    if (queued) return;
    queued = true;
    setTimeout(() => { queued = false; load().catch(() => {}); }, 60);
  };
  load().then(() => {
    // Mientras cargaba, quizá ya se ha elegido otra pantalla.
    if (!pane.hasChildNodes()) recovering.phrase ? nav.backup() : nav.home();
    requests();
  });
  return {
    nav,
    change: (c) => { refresh(); view?.change?.(c); },
    drop: (files) => view?.drop ? view.drop(files) : files.forEach((f) => call("discard_file", { id: f.id })),
  };
}

/** Enlaces abiertos desde fuera y avisos pulsados. Un enlace nunca acepta por sí solo. */
async function requests() {
  if (!home) return; // Se recogerá al terminar el alta.
  const r = await call("take_request");
  if (r.invite) home.nav.accept(r.invite);
  else if (r.open) home.nav.open(r.open);
}

async function show() {
  const s = await call("phase");
  if (s.phase === phase) return;
  phase = s.phase;
  stop?.();
  stop = home = null;
  document.querySelectorAll("dialog").forEach((d) => d.close());
  switch (phase) {
    case "New": return setup(root, s.device);
    case "Locked": return locked(root);
    case "Linking": stop = linking(root); return;
    case "Unreadable": return unreadable(root);
    case "Ready": case "Revoked": home = start(await call("my_id"), phase === "Revoked"); return;
    default: put(root, h("p", { class: "blank", role: "status" }, "Abriendo…"));
  }
}

// Lo que se suelta fuera de su sitio no debe abrirse en la ventana.
for (const e of ["dragover", "drop"]) addEventListener(e, (x) => x.preventDefault());
addEventListener("contextmenu", (e) => { if (!e.target.closest("input, textarea")) e.preventDefault(); });

await Promise.all([
  listen("phase", () => run(show)),
  listen("change", (e) => home?.change(e.payload)),
  listen("request", () => run(requests)),
  listen("dropped", (e) => run(async () => home?.drop(e.payload))),
  listen("failed", (e) => say(explain(e.payload))),
]);
await run(show);
