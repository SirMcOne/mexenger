import { button, call, confirm, dialog, field, form, h, option, other, page, put } from "./core.js";

export async function leaveGroup(id) {
  if (await confirm("¿Salir del grupo?", "Dejarás de recibir sus mensajes y los demás verán que has salido. Para volver, alguien tendrá que añadirte.", "Salir del grupo")) await call("leave_group", { conv: id });
}

const friends = (chats) => chats.filter((c) => c.peer && c.contact === "Accepted");
function pickList(people) {
  const picked = new Set();
  const el = h("fieldset", null, h("legend", null, "Contactos"), people.map((c) =>
    option(other(c.name), null, { type: "checkbox", onchange: (e) => e.target.checked ? picked.add(c.peer) : picked.delete(c.peer) })));
  return [el, picked];
}

export function newGroup(root, nav) {
  const people = friends(nav.chats());
  if (!people.length) {
    put(root, page("Nuevo grupo", nav.home, h("p", null, "Primero invita a alguien: solo puedes añadir a tus contactos.")));
    return;
  }
  const name = field("Nombre del grupo", { required: true });
  const [list, picked] = pickList(people);
  put(root, page("Nuevo grupo", nav.home,
    h("p", null, "Elige a quién añadir. Cada persona decide si acepta, y todas verán el nombre de las demás."),
    form([name, list], "Crear grupo", async () => nav.open(await call("create_group", { title: name.input.value.trim(), people: [...picked] })))));
  name.input.focus();
}

export function groupInfo(root, nav, id) {
  const title = h("h2"), body = h("div");
  put(root, page("Miembros", () => nav.open(id), title, body));
  const load = async () => {
    const g = await call("group_info", { conv: id });
    const conv = nav.chats().find((c) => c.id === id);
    const inside = conv && !conv.left && !nav.revoked && conv.contact === "Accepted" && !conv.rejoining;
    const admin = g.admin && inside;
    put(title, other(g.title));
    put(body,
      g.broken && h("p", { class: "error" }, "El grupo dejó de funcionar. Quien lo administra puede reiniciarlo."),
      g.broken && admin && button("Reiniciar el grupo", () => call("restart_group", { conv: id }), { class: "main" }),
      h("ul", { class: "rows" }, g.members.map((m) => h("li", null,
        h("span", null, other(m.name), h("small", null, [m.me && "tú", m.admin && "administra", m.pending && "añadiendo…", !m.me && !m.contact && "no es contacto tuyo", m.verified && "verificado"].filter(Boolean).join(" · "))),
        admin && !m.me && h("div", { class: "actions" },
          !m.pending && button(m.admin ? "Quitar como administrador" : "Nombrar administrador", () => call("set_group_admin", { conv: id, user: m.id, on: !m.admin })),
          button("Quitar", async () => {
            if (await confirm(`¿Quitar a «${m.name}»?`, "No recibirá los mensajes nuevos. Conserva los que ya tenía.", "Quitar")) await call("remove_member", { conv: id, user: m.id });
          }, { class: "danger" }))))),
      h("div", { class: "actions start" },
        admin && !g.broken && h("button", { type: "button", class: "main", onclick: () => add(g) }, "Añadir miembros"),
        admin && !g.broken && h("button", { type: "button", onclick: () => rename(g) }, "Cambiar el nombre"),
        conv && !conv.left && !nav.revoked && button("Salir del grupo", () => leaveGroup(id), { class: "danger" })));
  };
  const add = (g) => dialog("Añadir miembros", (close) => {
    const inside = new Set(g.members.map((m) => m.id));
    const people = friends(nav.chats()).filter((c) => !inside.has(c.peer));
    const [list, picked] = pickList(people);
    return [
      people.length ? form([list], "Añadir", async () => {
        if (picked.size) await call("add_members", { conv: id, people: [...picked] });
        close();
      }) : h("p", null, "Todos tus contactos ya están en el grupo."),
      h("button", { type: "button", onclick: () => close() }, "Cancelar"),
    ];
  });
  const rename = (g) => dialog("Cambiar el nombre", (close) => {
    const name = field("Nombre del grupo", { value: g.title, required: true, autofocus: true });
    return [form([name], "Guardar", async () => {
      await call("rename_group", { conv: id, title: name.input.value.trim() });
      close();
    }), h("button", { type: "button", onclick: () => close() }, "Cancelar")];
  });
  load();
  return { change: (c) => (c.kind === "Conversations" || c.kind === "All") && load().catch(() => {}) };
}
