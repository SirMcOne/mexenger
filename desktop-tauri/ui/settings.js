import { button, call, confirm, dialog, field, form, h, option, page, phraseField, plural, put, when, words } from "./core.js";
import { recovering } from "./setup.js";

export function settings(root, nav) {
  const body = h("div");
  put(root, page("Ajustes", nav.home, body));
  (async () => {
    const [s, id] = await Promise.all([call("settings"), call("my_id")]);
    const save = () => call("set_settings", { background: background.checked, preview: preview.checked });
    const a = option("Seguir conectado al cerrar la ventana", "Así recibes avisos. Para volver a verla, usa el icono de la bandeja o abre mexenger otra vez.", { type: "checkbox", checked: s.background, onchange: save });
    const b = option("Mostrar quién escribe y qué en los avisos", "Puede verlos quien mire la pantalla, aunque esté bloqueada.", { type: "checkbox", checked: s.preview, onchange: save });
    const [background, preview] = [a, b].map((o) => o.querySelector("input"));
    put(body,
      h("button", { type: "button", class: "row", onclick: nav.devices }, "Dispositivos"),
      !nav.revoked && h("button", { type: "button", class: "row", onclick: nav.backup }, "Copia de seguridad"),
      h("h2", null, "Avisos"), a, b,
      h("h2", null, "Tu identificador"), h("p", { class: "mono" }, id.match(/.{1,4}/g).join(" ")),
      h("button", { type: "button", onclick: () => call("quit") }, "Salir de mexenger"));
  })();
}

export function devices(root, nav) {
  const body = h("div");
  put(root, page("Dispositivos", nav.settings, body));
  const load = async () => {
    const { admin, devices } = await call("devices");
    put(body,
      h("p", null, admin ? "Todos reciben tus mensajes. Tus contactos ven cuándo añades o quitas uno." : "Todos reciben tus mensajes. Solo el dispositivo principal puede añadir o quitar otros."),
      h("ul", { class: "rows" }, devices.map((d) => h("li", null,
        h("span", null, d.name || "Dispositivo sin nombre", h("small", null, d.this ? "Este dispositivo" : d.synced ? "" : "Terminando el alta…")),
        admin && !d.this && button("Quitar", async () => {
          if (await confirm(`¿Quitar «${d.name}»?`, "Dejará de recibir mensajes. Lo que ya recibió seguirá en él: si lo has perdido, no se puede borrar desde aquí. Si tienes copia de seguridad, cambia también la contraseña de ese almacenamiento.", "Quitar")) await call("revoke_device", { id: d.id });
        })))),
      admin && !nav.revoked && h("button", { type: "button", class: "main", onclick: add }, "Añadir dispositivo"));
  };
  const add = () => dialog("Añadir dispositivo", (close) => {
    const code = field("Pega aquí el código", { tag: "textarea", rows: 4, required: true });
    return [
      h("p", null, "En el dispositivo nuevo, elige «Ya uso mexenger en otro dispositivo» y copia el código que muestra."),
      h("p", { class: "warning" }, "Nadie necesita que pegues un código para ayudarte, verificarte o darte un premio. Quien te lo pida quiere leer tus mensajes."),
      form([code], "Continuar", async () => {
        const uri = code.input.value;
        const name = await call("inspect_device", { uri });
        if (await confirm(`¿Añadir «${name}»?`, "Podrá leer y escribir en todas tus conversaciones. Continúa solo si es tuyo y lo tienes delante.", "Añadir")) {
          await call("approve_device", { uri });
          close();
        }
      }),
      h("button", { type: "button", onclick: () => close() }, "Cancelar"),
    ];
  });
  load();
  return { change: (c) => (c.kind === "Devices" || c.kind === "All") && load() };
}

export function backup(root, nav) {
  let editing = false;
  const body = h("div");
  const leave = () => { recovering.phrase = null; nav.settings(); };
  put(root, page("Copia de seguridad", leave, body));

  function configure() {
    const f = {
      url: field("Dirección de la carpeta", { required: true, placeholder: "https://nube.ejemplo.org/remote.php/dav/files/yo/mexenger" }),
      user: field("Usuario", { required: true }), password: field("Contraseña", { type: "password", required: true }),
      endpoint: field("Dirección del servicio", { required: true, placeholder: "https://s3.ejemplo.org" }), region: field("Región (opcional)"),
      bucket: field("Bucket", { required: true }), prefix: field("Carpeta (opcional)"),
      key: field("Clave de acceso", { required: true }), secret: field("Clave secreta", { type: "password", required: true }),
    };
    const kinds = {
      webdav: ["WebDAV", "Nextcloud, ownCloud y la mayoría de los NAS", ["url", "user", "password"]],
      s3: ["Compatible con S3", "MinIO, Backblaze B2, Cloudflare R2, Amazon S3…", ["endpoint", "region", "bucket", "prefix", "key", "secret"]],
      folder: ["Carpeta de este equipo", "Un disco externo o una carpeta que ya sincronizas. No sirve a tus otros dispositivos.", []],
    };
    let kind = "webdav";
    const fields = h("div"), extra = h("div");
    const draw = () => put(fields, kinds[kind][2].map((k) => f[k]));
    draw();
    put(body,
      h("p", null, recovering.phrase
        ? "Indica dónde guardabas la copia de seguridad para recuperar tus contactos y mensajes. Si no tenías ninguna, vuelve atrás."
        : "Guarda tus contactos, mensajes y archivos en un almacenamiento tuyo, cifrados antes de salir de este equipo. Se recuperan con tu frase de 24 palabras y sirven a todos tus dispositivos."),
      h("fieldset", null, h("legend", null, "Dónde guardarla"), Object.entries(kinds).map(([k, [t, n]]) =>
        option(t, n, { type: "radio", name: "place", checked: k === kind, onchange: () => { kind = k; draw(); } }))),
      form([fields, extra], "Comprobar y activar", async () => {
        const place = { kind, ...Object.fromEntries(kinds[kind][2].map((k) => [k, f[k].input.value.trim()])) };
        const typed = extra.querySelector("textarea");
        const phrase = typed ? words(typed.value).join(" ") : recovering.phrase;
        try {
          if (await call("set_backup", { place, phrase })) {
            recovering.phrase = null;
            editing = false;
            await load();
          }
        } catch (e) {
          if (e?.kind === "phrase_needed" && !typed) put(extra, phraseField());
          throw e;
        }
      }));
  }

  async function load() {
    const s = await call("backup_status");
    if (editing) return;
    if (!s.location) {
      editing = true;
      configure();
      return;
    }
    const pending = [
      s.pending > 0 && plural(s.pending, "Falta por guardar %d mensaje.", "Faltan por guardar %d mensajes."),
      s.files > 0 && plural(s.files, "Falta por guardar %d archivo.", "Faltan por guardar %d archivos."),
    ].filter(Boolean);
    put(body,
      h("p", { class: "mono" }, s.location),
      s.restoring && h("p", { role: "status" }, "Leyendo la copia guardada…"),
      s.error && h("p", { class: "error" }, `No se pudo completar: ${s.error}. Se volverá a intentar.`),
      s.missing > 0 && h("p", { class: "error" }, plural(s.missing, "Falta o está dañada %d parte de la copia.", "Faltan o están dañadas %d partes de la copia.") + " Algunos mensajes no se han podido recuperar."),
      s.last && h("p", null, `Última subida: ${when(s.last)}`),
      pending.length ? pending.map((p) => h("p", null, p)) : !s.restoring && !s.error && h("p", null, "Todo está guardado."),
      h("p", { class: "note" }, "Se guarda cada pocos minutos mientras mexenger está abierto. Quien administra el almacenamiento ve cuánto ocupa y cuándo cambia, pero no el contenido."),
      h("div", { class: "actions start" },
        button("Guardar ahora", () => call("backup_now"), { class: "main" }),
        h("button", { type: "button", onclick: () => { editing = true; configure(); } }, "Usar otro almacenamiento"),
        button("Desactivar", async () => {
          if (await confirm("¿Desactivar la copia de seguridad?", "Se desactiva en todos tus dispositivos. Lo ya guardado seguirá allí hasta que lo borres.", "Desactivar")) await call("disable_backup");
        }, { class: "danger" })));
  }
  load();
  return { change: (c) => (c.kind === "Archive" || c.kind === "All") && load() };
}
