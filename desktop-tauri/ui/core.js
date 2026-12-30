// Piezas comunes. El contenido ajeno solo entra como texto: aquí no se
// interpreta HTML en ningún sitio.
const { invoke } = window.__TAURI__.core;
export const { listen } = window.__TAURI__.event;
export const call = (name, args) => invoke(name, args);

/** Lo que recibe el foco al mostrarse. El atributo `autofocus` actúa más tarde,
 *  al pintar, y se lo quitaría a quien ya está escribiendo en otro campo. */
const first = new WeakSet();
const focusFirst = (el) => [...el.querySelectorAll("input, button")].find((x) => first.has(x))?.focus();

/** Crea un elemento. Las propiedades `on…` son eventos; los hijos, nodos o texto. */
export function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props ?? {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "autofocus") { first.add(el); continue; }
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class" || k.includes("-") || k === "role" || k === "for" || k === "list") el.setAttribute(k === "class" ? "class" : k, v);
    else el[k] = v;
  }
  put(el, ...kids);
  return el;
}
export function put(el, ...kids) {
  el.replaceChildren(...kids.flat(3).filter((k) => k !== null && k !== undefined && k !== false));
  if (el.isConnected) focusFirst(el);
}
/** Texto escrito por otra persona: aislado, por si cambia el sentido de escritura. */
export const other = (s) => h("bdi", null, s);

export const plural = (n, one, many) => (n === 1 ? one : many).replace("%d", n);
const stamp = new Intl.DateTimeFormat("es", { dateStyle: "short", timeStyle: "short" });
export const when = (ms) => stamp.format(new Date(ms));
export const size = (n) => n < 1024 ? `${n} B` : n < 1048576 ? `${Math.round(n / 1024)} KB` : `${(n / 1048576).toFixed(1).replace(".", ",")} MB`;

// ---- Errores ----

export function explain(e) {
  switch (e?.kind) {
    case "network": return "No hay conexión con el relay. Inténtalo de nuevo.";
    case "invalid": return `Revisa los datos: ${e.what} no es válido.`;
    case "relay": return "El relay rechazó la petición. Comprueba el código de acceso.";
    case "storage": return `Copia de seguridad: ${e.what}.`;
    case "too_big": return "El máximo es de 100 MB.";
    case "not_viewable": return "No se puede mostrar esta imagen.";
    case "wrong_password": return "La contraseña no es correcta.";
    case "phrase_needed": return "Aquí ya hay una copia tuya. Escribe la frase para recuperarla.";
    default: return "Algo falló. Inténtalo de nuevo.";
  }
}
let hiding;
function hush() {
  clearTimeout(hiding);
  const t = document.getElementById("toast");
  if (t.matches(":popover-open")) t.hidePopover();
}
export function say(text) {
  const t = document.getElementById("toast");
  t.textContent = text;
  // Se vuelve a abrir para quedar por encima de los diálogos.
  hush();
  t.showPopover();
  hiding = setTimeout(hush, 6000);
}
/** Ejecuta una acción y muestra el error, si lo hay. Devuelve si salió bien. */
export async function run(action) {
  hush();
  try {
    await action();
    return true;
  } catch (e) {
    if (!e?.kind) console.error(e);
    say(explain(e));
    return false;
  }
}

// ---- Controles ----

/** Botón que no se puede pulsar dos veces mientras trabaja. */
export function button(label, action, props = {}) {
  const b = h("button", { type: "button", ...props, onclick: async () => {
    b.disabled = true;
    b.setAttribute("aria-busy", "true");
    await run(action);
    b.disabled = false;
    b.removeAttribute("aria-busy");
  } }, label);
  return b;
}
let ids = 0;
/** Campo con su etiqueta. El valor se lee en `.input.value`. */
export function field(label, props = {}) {
  const id = `f${++ids}`;
  const { tag = "input", ...rest } = props;
  const input = h(tag, { id, autocomplete: "off", spellcheck: false, ...rest });
  const el = h("div", { class: "field" }, h("label", { for: id }, label), input);
  el.input = input;
  return el;
}
export function option(title, note, props) {
  return h("label", { class: "option" }, h("input", props), h("span", null, title, note && h("small", null, note)));
}
/** Formulario que se envía con Intro. */
export function form(kids, label, action) {
  const b = h("button", { type: "submit", class: "main" }, label);
  return h("form", { onsubmit: async (e) => {
    e.preventDefault();
    if (b.disabled) return;
    b.disabled = true;
    await run(action);
    b.disabled = false;
  } }, kids, b);
}

/** Muestra un diálogo. `build(close)` devuelve su contenido. */
export function dialog(title, build, cls = "") {
  return new Promise((done) => {
    let result;
    const close = (r) => { result = r; d.close(); };
    const d = h("dialog", { class: cls, onclose: () => { d.remove(); done(result); }, "aria-label": title });
    put(d, h("h2", null, title), build(close));
    document.body.append(d);
    d.showModal();
    focusFirst(d);
  });
}
export const confirm = (title, text, action, danger = true) => dialog(title, (close) => [
  h("p", null, text),
  h("div", { class: "actions" },
    h("button", { type: "button", autofocus: true, onclick: () => close(false) }, "Cancelar"),
    h("button", { type: "button", class: danger ? "danger" : "main", onclick: () => close(true) }, action)),
]);

export function askPassword(fresh) {
  return dialog(fresh ? "Elige una contraseña" : "Contraseña", (close) => {
    const a = field("Contraseña", { type: "password", autofocus: true });
    const b = fresh && field("Repite la contraseña", { type: "password" });
    const note = h("p", { class: "error" });
    return h("form", { onsubmit: (e) => {
      e.preventDefault();
      const v = a.input.value;
      if (fresh && [...v].length < 8) note.textContent = "Usa al menos 8 caracteres; mejor, varias palabras.";
      else if (fresh && v !== b.input.value) note.textContent = "Las contraseñas no coinciden.";
      else close(v);
    } },
      fresh && h("p", null, "Este sistema no tiene donde guardar la clave de tus mensajes. La protegerá una contraseña, que se pedirá al abrir mexenger. Si la olvidas, solo podrás recuperar tu cuenta con la frase."),
      a, b, note,
      h("div", { class: "actions" }, h("button", { type: "button", onclick: () => close() }, "Cancelar"), h("button", { type: "submit", class: "main" }, "Continuar")));
  });
}
/** Repite la acción con una contraseña si el sistema no puede guardar la clave. */
export async function withPassword(fresh, action) {
  try {
    await action(null);
  } catch (e) {
    if (e?.kind !== "password_needed") throw e;
    const p = await askPassword(fresh);
    if (p) await action(p);
  }
}

/** Pantalla de una columna con título. */
export const page = (title, back, ...kids) => h("section", { class: "page" },
  h("header", null, back && h("button", { type: "button", class: "back", onclick: back }, "Volver"), h("h1", null, title)),
  h("div", { class: "body" }, kids));

export async function copy(text) {
  await navigator.clipboard.writeText(text);
  say("Copiado");
}
export const words = (s) => s.toLowerCase().split(/\s+/).filter(Boolean);
export function phraseField() {
  return field("Frase de 24 palabras", { tag: "textarea", rows: 3, class: "phrase" });
}
