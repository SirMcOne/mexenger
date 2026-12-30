import { button, call, confirm, copy, field, form, h, page, phraseField, put, withPassword, words } from "./core.js";

/** Frase recién usada para recuperar la cuenta, por si hay que abrir con ella la copia. */
export const recovering = { phrase: null };

const secret = (on) => call("secret_screen", { on });

export function setup(root, device) {
  const data = { name: "", relay: "", code: "", device };
  const show = (...kids) => put(root, ...kids);
  const relayFields = () => {
    const relay = field("Dirección del relay", { value: data.relay, placeholder: "https://relay.ejemplo.org", required: true, type: "text", inputMode: "url" });
    const code = field("Código de acceso (si el relay lo pide)", { value: data.code, type: "password" });
    return [relay, code];
  };
  const base = () => ({ relay: data.relay, code: data.code || null });

  function profile() {
    const name = field("Nombre que verán tus contactos", { value: data.name, required: true, autofocus: true });
    const [relay, code] = relayFields();
    const keep = () => Object.assign(data, { name: name.input.value.trim(), relay: relay.input.value.trim(), code: code.input.value.trim() });
    const f = form([
      h("p", null, "No hay cuenta ni número de teléfono. Tu identidad vive en este equipo."), name, relay, code,
    ], "Continuar", async () => { keep(); if (data.name) await phrase(); });
    show(page("Crea tu identidad", null, f,
      h("button", { type: "button", onclick: () => { keep(); if (f.reportValidity()) restore(); } }, "Ya tengo una frase de recuperación"),
      h("button", { type: "button", onclick: () => { keep(); link(); } }, "Ya uso mexenger en otro dispositivo")));
  }

  async function phrase() {
    await secret(true);
    const list = words(await call("new_phrase"));
    const leave = (next) => { secret(false); next(); };
    const write = () => show(page("Anota estas 24 palabras", () => leave(profile),
      h("p", null, "Son la única forma de recuperar tu identidad. Escríbelas en papel, en orden. No hagas una captura de pantalla."),
      h("ol", { class: "words" }, list.map((w) => h("li", null, w))),
      h("button", { type: "button", class: "main", onclick: check }, "Ya las anoté")));
    const check = () => {
      const asked = list.map((_, i) => i).sort(() => Math.random() - 0.5).slice(0, 3).sort((a, b) => a - b);
      const fields = asked.map((i) => field(`Palabra número ${i + 1}`, { required: true }));
      const wrong = h("p", { class: "error" });
      show(page("Comprueba la copia", write, form([...fields, wrong], "Crear identidad", async () => {
        const ok = asked.every((w, i) => fields[i].input.value.trim().toLowerCase() === list[w]);
        wrong.textContent = ok ? "" : "No coincide con la frase";
        if (ok) await create(list.join(" "));
      })));
      fields[0].input.focus();
    };
    write();
  }

  async function create(phrase) {
    await withPassword(true, (password) => call("create", { setup: { ...base(), name: data.name, phrase, password } }));
    secret(false);
  }

  function restore() {
    secret(true);
    const p = phraseField();
    show(page("Recuperar", () => { secret(false); profile(); },
      h("p", null, "Después podrás conectar tu copia de seguridad para recuperar contactos y mensajes. Sin ella, solo recuperas tu identidad. Si aún tienes otro dispositivo con tu cuenta, vincúlalo en lugar de esto: recuperar lo deja fuera."),
      form([p], "Recuperar", async () => {
        const phrase = words(p.input.value).join(" ");
        // La ventana cambia en cuanto se crea: hay que anotarlo antes.
        recovering.phrase = phrase;
        try {
          await create(phrase);
        } catch (e) {
          recovering.phrase = null;
          throw e;
        }
      })));
    p.input.focus();
  }

  function link() {
    const name = field("Nombre de este dispositivo", { value: data.device, required: true });
    const [relay, code] = relayFields();
    show(page("Vincular dispositivo", profile,
      h("p", null, "Tendrás las mismas conversaciones a partir de ahora. Los mensajes anteriores solo llegan si tienes activada la copia de seguridad. Usa el mismo relay que tu dispositivo principal."),
      form([name, relay, code], "Mostrar código", async () => {
        Object.assign(data, { device: name.input.value.trim(), relay: relay.input.value.trim(), code: code.input.value.trim() });
        await withPassword(true, (password) => call("link", { setup: { ...base(), device: data.device, password } }));
      })));
  }
  profile();
}

const SVG = "http://www.w3.org/2000/svg";
function qr(rows) {
  const n = rows.length + 8;
  const svg = document.createElementNS(SVG, "svg");
  svg.setAttribute("viewBox", `0 0 ${n} ${n}`);
  svg.setAttribute("class", "qr");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "Código QR para vincular este dispositivo");
  const path = document.createElementNS(SVG, "path");
  path.setAttribute("d", rows.flatMap((r, y) => [...r.matchAll(/1+/g)].map((m) => `M${m.index + 4} ${y + 4}h${m[0].length}v1h-${m[0].length}z`)).join(""));
  svg.append(path);
  return svg;
}

export function linking(root) {
  let gone = false;
  const place = h("div", { class: "center" }, h("p", { role: "status" }, "Conectando con el relay…"));
  put(root, page("Vincular dispositivo", null,
    h("p", null, "En tu dispositivo principal, abre Ajustes, Dispositivos, Añadir dispositivo, y escanea este código. Si no tiene cámara, copia el código y pégalo allí. Deja abiertas las dos aplicaciones."),
    place, button("Cancelar", () => withPassword(false, (password) => call("cancel_link", { password })))));
  (async () => {
    while (!gone) {
      try {
        const c = await call("link_code");
        if (!gone) put(place, qr(c.rows), button("Copiar el código", () => copy(c.uri)));
        // El código vale una hora.
        await new Promise((r) => setTimeout(r, 50 * 60_000));
      } catch {
        await new Promise((r) => setTimeout(r, 3000));
      }
    }
  })();
  return () => { gone = true; };
}

const aside = (label) => button(label, async () => {
  if (await confirm("¿Empezar de nuevo?", "Los datos actuales se apartan, no se borran. Podrás recuperar tu identidad con la frase.", "Empezar de nuevo")) await call("set_aside");
});

export function locked(root) {
  const p = field("Contraseña", { type: "password", required: true });
  put(root, page("mexenger está bloqueado", null,
    form([p], "Abrir", async () => {
      const password = p.input.value;
      p.input.value = "";
      await call("unlock", { password });
    }), aside("He olvidado la contraseña")));
  p.input.focus();
}

export function unreadable(root) {
  put(root, page("No se pueden abrir tus mensajes", null,
    h("p", null, "Este equipo no puede descifrar la base de datos, o ya la usa otro programa. Comprueba que el llavero del sistema está desbloqueado, y vuelve a abrir mexenger. Si continúa, puedes recuperar tu identidad con la frase. Los datos actuales se apartan, no se borran."),
    h("button", { type: "button", class: "main", onclick: () => call("quit") }, "Salir"), aside("Apartar y empezar de nuevo")));
}
