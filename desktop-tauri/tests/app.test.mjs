import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { deflateSync } from "node:zlib";
import { join } from "node:path";
import { after, before, describe, test } from "node:test";
import { App, build, cli, dir, relay, stopAll, until } from "./driver.mjs";

let url;
before(async () => { build(); url = await relay(); }, { timeout: 900_000 });
after(stopAll);

/** PNG de un color con un texto oculto. */
function png(w, h, secret) {
  const table = Array.from({ length: 256 }, (_, n) => { for (let k = 0; k < 8; k++) n = n & 1 ? 0xedb88320 ^ (n >>> 1) : n >>> 1; return n >>> 0; });
  const crc = (b) => { let c = 0xffffffff; for (const x of b) c = table[(c ^ x) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
  const part = (type, data) => {
    const b = Buffer.concat([Buffer.from(type), data]), out = Buffer.alloc(b.length + 8);
    out.writeUInt32BE(data.length); b.copy(out, 4); out.writeUInt32BE(crc(b), b.length + 4);
    return out;
  };
  const head = Buffer.alloc(13);
  head.writeUInt32BE(w); head.writeUInt32BE(h, 4); head.set([8, 2], 8);
  const rows = Buffer.concat(Array.from({ length: h }, (_, y) => Buffer.concat([Buffer.from([0]), Buffer.alloc(w * 3, y % 255)])));
  return Buffer.concat([Buffer.from("89504e470d0a1a0a", "hex"), part("IHDR", head), part("tEXt", Buffer.from(`GPS\0${secret}`)), part("IDAT", deflateSync(rows)), part("IEND", Buffer.alloc(0))]);
}
const files = (d) => readdirSync(d, { recursive: true, withFileTypes: true }).filter((f) => f.isFile()).map((f) => join(f.parentPath, f.name));

describe("escritorio", { concurrency: true }, () => {
  test("una conversación completa", { timeout: 240_000 }, async () => {
    const pick = join(dir, "vacaciones.png"), out = join(dir, "ana");
    writeFileSync(pick, png(600, 300, "SECRETO-GPS"));
    const ana = new App("ana", { env: { MX_TEST_PICK: pick, MX_TEST_SAVE: out } });
    const bruno = cli("bruno");
    bruno("init", "--name", "Bruno", "--relay", url);
    await ana.open();
    const phrase = await ana.signUp("Ana", url);
    await ana.click("Invitar a alguien");
    await ana.click("Crear invitación");
    const uri = await until("invitación", () => ana.js("return document.querySelector('textarea')?.value"));
    bruno("join", uri);
    await ana.sees("Solicitud");
    await ana.click("Bruno", "nav .name");
    await ana.sees("Bruno quiere hablar contigo");
    await ana.shot("3-solicitud");
    await ana.click("Aceptar");

    // Texto en los dos sentidos. Lo ajeno nunca se interpreta.
    await ana.type("Mensaje", "Hola, Bruno");
    await ana.click("Enviar");
    await ana.sees("Hola, Bruno", "enviado");
    assert.match(bruno("read", "Ana"), /Hola, Bruno/);
    await ana.sees("leído");
    const attack = `<img src=x onerror="document.title='roto'"><script>alert(1)</script> mira https://example.org/a. y javascript:alert(1)`;
    bruno("send", "Ana", attack);
    await ana.sees(attack);
    assert.equal(await ana.js("return document.querySelectorAll('.log script, .log img').length"), 0);
    assert.deepEqual(await ana.js("return [...document.querySelectorAll('.link')].map((l) => l.textContent)"), ["https://example.org/a"]);
    await ana.click("https://example.org/a", ".link");
    await ana.sees("¿Abrir en el navegador?", "https://example.org/a");
    await ana.click("Cancelar");
    await until("leído por Ana", () => bruno("read", "Ana").includes("✓✓ leído"));

    // Editar y eliminar desde el menú.
    const menu = () => ana.click("⋯", "article.own .more");
    await menu();
    await ana.click("Editar", ".menu button");
    await ana.type("Mensaje", "Hola otra vez");
    await ana.click("Guardar");
    await ana.sees("Hola otra vez", "editado");
    await menu();
    await ana.click("Eliminar", ".menu button");
    await ana.sees("¿Eliminar este mensaje?");
    await ana.click("Eliminar");
    await ana.sees("Mensaje eliminado");
    await until("borrado", () => !bruno("read", "Ana").includes("Hola otra vez"));

    // La foto sale sin sus datos ocultos; el original, intacto.
    await ana.click("Adjuntar");
    await ana.sees("¿Enviar esta imagen?", "vacaciones.png");
    await ana.shot("4-enviar-foto");
    await ana.click("Enviar foto");
    await ana.click("Adjuntar");
    await ana.click("Enviar original");
    const got = await until("archivos", () => {
      const ids = [...bruno("read", "Ana").matchAll(/^([0-9a-f]+) .*\[archivo: (\S+\.(?:jpg|png)),/gm)];
      return ids.length === 2 && ids;
    });
    for (const [, id, name] of got) {
      await until(name, () => { bruno("save", "Ana", id, dir + "/bruno-" + name); return true; });
      const b = readFileSync(dir + "/bruno-" + name);
      assert.equal(b.includes("SECRETO-GPS"), name === "vacaciones.png", name);
      assert.equal(b.equals(readFileSync(pick)), name === "vacaciones.png", name);
    }
    // Recibir, ver y guardar.
    writeFileSync(join(dir, "nota.txt"), "contenido");
    bruno("send-file", "Ana", join(dir, "nota.txt"));
    await ana.sees("nota.txt");
    await until("guardar", async () => { await ana.click("nota.txt", ".file bdi"); return existsSync(join(out, "nota.txt")); });
    await until("contenido", () => readFileSync(join(out, "nota.txt"), "utf8") === "contenido");
    await ana.click("vacaciones.png", ".file bdi");
    await until("imagen", () => ana.js("return document.querySelector('dialog img')?.naturalWidth === 600"));
    await ana.click("Cerrar");
    await ana.shot("5-chat");

    // Verificación, grupo y ajustes.
    await ana.click("Verificar identidad");
    await ana.shot("6-verificar");
    await ana.click("Coinciden");
    await ana.sees("Identidad verificada");
    await ana.click("Nuevo grupo");
    await ana.type("Nombre del grupo", "Excursión");
    await ana.click("Bruno", ".option");
    await ana.shot("7-nuevo-grupo");
    await ana.click("Crear grupo");
    await ana.sees("Creaste el grupo", "Añadiste a Bruno");
    await until("alta", () => bruno("chats").includes("Excursión"));
    bruno("accept", "Excursión");
    bruno("send", "Excursión", "¡Me apunto!");
    await ana.sees("¡Me apunto!");
    await ana.type("Mensaje", "Perfecto");
    await ana.click("Enviar");
    bruno("read", "Excursión");
    await ana.sees("leído");
    await ana.shot("8-grupo");
    await menu();
    await ana.click("Quién lo ha recibido", ".menu button");
    await ana.sees("Bruno", "leído");
    await ana.click("Cerrar");
    await ana.click("Miembros");
    await ana.click("Nombrar administrador");
    await ana.click("Cambiar el nombre");
    await ana.type("Nombre del grupo", "Montaña");
    await ana.click("Guardar");
    await ana.sees("Montaña", "Quitar como administrador");
    await ana.shot("9-miembros");
    await until("nombre", () => bruno("chats").includes("Montaña"));
    await ana.click("Ajustes");
    await ana.click("Mostrar quién escribe y qué en los avisosPuede verlos quien mire la pantalla, aunque esté bloqueada.", ".option");
    await ana.shot("10-ajustes");

    // Nada legible en el disco, tampoco lo que guarda la ventana.
    await ana.close();
    for (const f of files(join(ana.home, "data")).concat(files(join(ana.home, "cache")), files(join(ana.home, "config")))) {
      const b = readFileSync(f);
      for (const s of ["Me apunto", "Perfecto", "Montaña", "SECRETO-GPS", phrase, phrase.split(" ").slice(0, 3).join(" ")]) assert.ok(!b.includes(s), `${s} en ${f}`);
    }
    assert.match(readFileSync(join(ana.data, "mx.key"), "utf8"), /"kind":"keyring"/);
    // Al volver a abrir todo sigue ahí. Un enlace solo rellena el formulario.
    const other = bruno("invite");
    await ana.open(other);
    await ana.sees("Montaña", "Bruno", "Aceptar una invitación");
    assert.equal(await ana.js("return document.querySelector('textarea').value"), other);
    await ana.click("Ajustes");
    // Una segunda copia entrega el enlace a la que ya está abierta y termina.
    const second = bruno("invite");
    assert.equal(await ana.again(second), 0);
    await until("segundo enlace", () => ana.js("return document.querySelector('textarea')?.value === arguments[0]", second));
    await ana.click("Ajustes");
    await ana.sees("Seguir conectado al cerrar la ventana");
    assert.deepEqual(await ana.js("return [...document.querySelectorAll('.option input')].map((i) => i.checked)"), [true, true]);
    await ana.close();
  });

  test("contraseña, vinculación y copia", { timeout: 240_000 }, async () => {
    const folder = join(dir, "copia");
    const eva = new App("eva", { keyring: false, env: { MX_TEST_FOLDER: folder } });
    const bruno = cli("bruno2");
    bruno("init", "--name", "Bruno", "--relay", url);
    await eva.open();
    const phrase = await eva.signUp("Eva", url, "correcto caballo batería");
    await eva.click("Aceptar una invitación");
    await eva.type("Pega aquí la invitación", bruno("invite"));
    await eva.click("Aceptar");
    await until("solicitud", () => bruno("chats").includes("Eva"));
    bruno("accept", "Eva");
    await eva.type("Mensaje", "Esto se guarda");
    await eva.click("Enviar");
    await eva.sees("Esto se guarda");
    await until("recibido", () => bruno("read", "Eva").includes("Esto se guarda"));

    // Bloqueo con contraseña.
    await eva.close();
    await eva.open();
    await eva.sees("mexenger está bloqueado");
    await eva.type("Contraseña", "otra contraseña cualquiera");
    await eva.click("Abrir");
    await eva.sees("La contraseña no es correcta");
    await eva.shot("11-bloqueado");
    await eva.type("Contraseña", "correcto caballo batería");
    await eva.click("Abrir");
    await eva.sees("Bruno", "Esto se guarda");

    // Otro escritorio, cancelado y vuelto a pedir.
    const nuevo = new App("nuevo");
    await nuevo.open();
    const ask = async () => {
      await nuevo.click("Ya uso mexenger en otro dispositivo");
      await nuevo.type("Nombre de este dispositivo", "Portátil");
      await nuevo.type("Dirección del relay", url);
      await nuevo.click("Mostrar código");
      await until("código", () => nuevo.js("return !!document.querySelector('svg.qr path')"));
    };
    await ask();
    await nuevo.shot("12-vincular");
    await nuevo.click("Cancelar");
    await nuevo.sees("Crea tu identidad");
    await ask();
    const code = (await nuevo.js(`const r = window.__TAURI__.core.invoke("link_code"); return r.then((c) => c.uri)`));
    await eva.click("Ajustes");
    await eva.click("Dispositivos");
    await eva.click("Añadir dispositivo");
    await eva.type("Pega aquí el código", code);
    await eva.click("Continuar");
    await eva.sees("¿Añadir «Portátil»?");
    await eva.shot("13-anadir-dispositivo");
    await eva.click("Añadir");
    await nuevo.sees("Bruno");
    await eva.sees("Portátil");
    // Bruno escribe cuando ya sabe que hay otro dispositivo.
    await until("aviso", () => bruno("read", "Eva").includes("dispositivo añadido"), 40_000);
    bruno("send", "Eva", "Para los dos");
    await nuevo.click("Bruno", "nav .name");
    await nuevo.sees("Para los dos");

    // Copia en una carpeta.
    await eva.click("Volver");
    await eva.click("Copia de seguridad");
    await eva.shot("14-copia");
    await eva.js(`[...document.querySelectorAll(".option")].find((o) => o.textContent.startsWith("Carpeta")).click()`);
    await eva.click("Comprobar y activar");
    await eva.sees("Guardar ahora");
    await eva.click("Guardar ahora");
    await eva.sees("Todo está guardado");
    await eva.shot("15-copia-activa");

    // Quitar el otro dispositivo lo deja en solo lectura.
    await eva.click("Volver");
    await eva.click("Dispositivos");
    await eva.click("Quitar");
    await eva.sees("¿Quitar «Portátil»?");
    await eva.click("Quitar");
    await nuevo.sees("Este dispositivo fue desvinculado de tu cuenta");
    await nuevo.shot("16-desvinculado");
    await nuevo.close();
    await eva.close();

    // Un equipo nuevo recupera todo con la frase y la copia.
    const otra = new App("otra", { env: { MX_TEST_FOLDER: folder } });
    await otra.open();
    await otra.type("Nombre que verán tus contactos", "Eva");
    await otra.type("Dirección del relay", url);
    await otra.click("Ya tengo una frase de recuperación");
    await otra.type("Frase de 24 palabras", phrase);
    await otra.click("Recuperar");
    await otra.sees("Indica dónde guardabas la copia");
    await otra.js(`[...document.querySelectorAll(".option")].find((o) => o.textContent.startsWith("Carpeta")).click()`);
    await otra.click("Comprobar y activar");
    await otra.click("Bruno", "nav .name");
    await otra.sees("Esto se guarda", "Para los dos");
    await otra.close();
  });

  test("la ventana está cerrada", { timeout: 60_000 }, async () => {
    const x = await new App("aislada").open();
    await x.sees("Crea tu identidad");
    // Ni código en línea, ni red, ni otras páginas.
    const r = await x.js(`
      const s = document.createElement("script"); s.textContent = "window.roto = 1"; document.body.append(s);
      const t = {};
      try { new Function("1")(); t.eval = true; } catch { t.eval = false; }
      try { await fetch(arguments[0]); t.red = true; } catch { t.red = false; }
      const i = new Image(); t.imagen = await new Promise((r) => { i.onload = () => r(true); i.onerror = () => r(false); i.src = arguments[0] + "/x.png"; });
      t.inline = window.roto === 1;
      for (const [k, cmd, a] of [["archivo", "plugin:dialog|open", { options: {} }], ["ventana", "plugin:window|close", { label: "main" }], ["ruta", "plugin:path|resolve_directory", { directory: 1 }]])
        t[k] = await window.__TAURI__.core.invoke(cmd, a).then(() => true, () => false);
      t.enlace = await window.__TAURI__.core.invoke("open_link", { url: "file:///etc/passwd" }).then(() => true, () => false);
      return t;`, url);
    assert.deepEqual(r, { eval: false, red: false, imagen: false, inline: false, archivo: false, ventana: false, ruta: false, enlace: false });
    await x.js("location.href = arguments[0]", url);
    await x.sees("Crea tu identidad");
    await x.close();
  });
});
