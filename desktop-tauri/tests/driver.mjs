// Maneja la app real por WebDriver, contra un relay real. Sin dependencias.
import { execFileSync, spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

const REPO = resolve(import.meta.dirname, "../..");
const BIN = join(REPO, "target/debug");
const SHOTS = process.env.MX_SHOTS;
export const dir = mkdtempSync(join(tmpdir(), "mx-desktop-"));
const children = [];

export function build() {
  execFileSync("cargo", ["build", "-q", "--locked", "-p", "mexenger-desktop", "-p", "mx"], { cwd: REPO, stdio: "inherit" });
  execFileSync("go", ["build", "-o", join(dir, "relay"), "./cmd/relay"], { cwd: join(REPO, "relay-go"), stdio: "inherit" });
}
const freePort = () => new Promise((ok) => {
  const s = createServer().listen(0, "127.0.0.1", () => { const { port } = s.address(); s.close(() => ok(port)); });
});
function start(cmd, args, env = {}) {
  // Grupo propio, para poder cerrar también lo que arranque.
  const p = spawn(cmd, args, { env: { ...process.env, ...env }, stdio: ["ignore", "ignore", "inherit"], detached: true });
  children.push(p);
  return p;
}
export function stopAll() {
  for (const p of children) try { process.kill(-p.pid, "SIGKILL"); } catch {}
  rmSync(dir, { recursive: true, force: true });
}
export async function until(what, f, ms = 20000) {
  const end = Date.now() + ms;
  let last;
  for (;;) {
    try { const r = await f(); if (r) return r; last = r; } catch (e) { last = e; }
    if (Date.now() > end) throw new Error(`no llegó a ocurrir: ${what} (${last?.message ?? last})`);
    await sleep(100);
  }
}
export async function relay() {
  const port = await freePort(), host = `127.0.0.1:${port}`;
  start(join(dir, "relay"), ["-host", host, "-listen", host, "-internal", "", "-insecure-no-limits", "-data", join(dir, "relay-data")]);
  await until("relay", async () => (await fetch(`http://${host}/`)).status > 0);
  return `http://${host}`;
}
/** Contacto manejado con `mx`. */
export function cli(name) {
  const run = (...args) => execFileSync(join(BIN, "mx"), ["--insecure", "--db", join(dir, `${name}.db`), ...args], { encoding: "utf8" }).trim();
  return run;
}

/** Pantalla virtual propia: así cada ventana puede tener el foco. */
async function display() {
  const p = spawn("Xvfb", ["-displayfd", "3", "-screen", "0", "1100x760x24", "-nolisten", "tcp"], { stdio: ["ignore", "ignore", "ignore", "pipe"], detached: true });
  children.push(p);
  return `:${String(await new Promise((ok) => p.stdio[3].once("data", ok))).trim()}`;
}

const ELEMENT = "element-6066-11e4-a52e-4f735466cecf";
/** App abierta con sus propios datos y, salvo que se diga, su propio llavero. */
export class App {
  constructor(name, { keyring = true, env = {} } = {}) {
    this.name = name;
    this.keyring = keyring;
    this.home = join(dir, name);
    this.data = join(this.home, "data", "mexenger.desktop");
    for (const d of ["data", "config", "cache", "run"]) mkdirSync(join(this.home, d), { recursive: true, mode: 0o700 });
    this.env = {
      HOME: this.home, XDG_DATA_HOME: join(this.home, "data"), XDG_CONFIG_HOME: join(this.home, "config"), XDG_CACHE_HOME: join(this.home, "cache"),
      XDG_RUNTIME_DIR: join(this.home, "run"), TAURI_AUTOMATION: "true", TAURI_WEBVIEW_AUTOMATION: "true", ...env,
    };
  }
  async open(...args) {
    if (!this.port) {
      this.port = await freePort();
      this.env.DISPLAY = await display();
      const drv = `exec WebKitWebDriver --host=127.0.0.1 --port=${this.port}`;
      if (this.keyring) {
        writeFileSync(join(this.home, "pw"), "x");
        start("dbus-run-session", ["--", "sh", "-c", `echo "$DBUS_SESSION_BUS_ADDRESS" > "$HOME/bus"; gnome-keyring-daemon --unlock --components=secrets < "$HOME/pw" >/dev/null; ${drv}`], this.env);
      } else start("sh", ["-c", drv], { ...this.env, DBUS_SESSION_BUS_ADDRESS: "unix:path=/nonexistent" });
      await until("driver", async () => (await fetch(`http://127.0.0.1:${this.port}/status`)).ok);
    }
    const caps = { "webkitgtk:browserOptions": { binary: this.binary ?? join(BIN, "mexenger"), args } };
    const r = await this.http("POST", "", { capabilities: { alwaysMatch: caps } });
    this.session = r.sessionId;
    await until("interfaz", () => this.js("return document.querySelector('#app')?.children.length > 0"));
    return this;
  }
  /** Abre el programa otra vez en la misma sesión. Devuelve su código de salida. */
  again(...args) {
    const DBUS_SESSION_BUS_ADDRESS = readFileSync(join(this.home, "bus"), "utf8").trim();
    const p = start(join(BIN, "mexenger"), args, { ...this.env, DBUS_SESSION_BUS_ADDRESS });
    return new Promise((ok) => p.once("exit", ok));
  }
  async close() {
    await this.http("DELETE", `/${this.session}`);
  }
  async http(method, path, body) {
    const r = await fetch(`http://127.0.0.1:${this.port}/session${path}`, { method, body: body && JSON.stringify(body) });
    const { value } = await r.json();
    if (value?.error) throw new Error(`${value.error}: ${value.message}`);
    return value;
  }
  js(script, ...args) {
    return this.http("POST", `/${this.session}/execute/sync`, { script, args });
  }
  /** Lo que se puede usar ahora: el diálogo abierto, el menú o la ventana. */
  find(selector, text) {
    return this.js(`
      const [sel, text] = arguments;
      const top = [...document.querySelectorAll("dialog[open]")].pop() ?? document;
      return [...top.querySelectorAll(sel)].filter((e) => e.checkVisibility() && !e.disabled && (text == null || e.textContent.trim() === text)).pop() ?? null;`, selector, text ?? null);
  }
  async click(text, selector = "button") {
    await until(`${this.name}: «${text}»`, async () => {
      const e = await this.find(selector, text);
      if (!e) return false;
      await this.http("POST", `/${this.session}/element/${e[ELEMENT]}/click`, {});
      return true;
    });
  }
  async type(label, text) {
    await until(`${this.name}: campo «${label}»`, async () => {
      const e = await this.js(`
        const top = [...document.querySelectorAll("dialog[open]")].pop() ?? document;
        const l = [...top.querySelectorAll("label")].find((l) => l.textContent === arguments[0]);
        return (l ? document.getElementById(l.htmlFor) : top.querySelector(\`[aria-label="\${arguments[0]}"]\`)) ?? null;`, label);
      if (!e) return false;
      await this.http("POST", `/${this.session}/element/${e[ELEMENT]}/clear`, {});
      await this.http("POST", `/${this.session}/element/${e[ELEMENT]}/value`, { text });
      return true;
    });
  }
  text() {
    return this.js(`return ([...document.querySelectorAll("dialog[open]")].pop() ?? document.body).innerText`);
  }
  sees(...all) {
    return until(`${this.name} ve ${all.join(", ")}`, async () => {
      const t = await this.text();
      const missing = all.filter((x) => !t.includes(x));
      if (missing.length) throw new Error(`falta «${missing[0]}» en:\n${t}`);
      return true;
    });
  }
  async shot(name) {
    if (!SHOTS) return;
    await sleep(300); // Que dé tiempo a pintar.
    mkdirSync(SHOTS, { recursive: true });
    writeFileSync(join(SHOTS, `${name}.png`), Buffer.from(await this.http("GET", `/${this.session}/screenshot`), "base64"));
  }
  /** Alta completa: copia la frase de la pantalla y responde a la comprobación. */
  async signUp(name, relay, password) {
    await this.type("Nombre que verán tus contactos", name);
    await this.type("Dirección del relay", relay);
    await this.shot("1-alta");
    await this.click("Continuar");
    await this.sees("Anota estas 24 palabras");
    const phrase = await this.js(`return [...document.querySelectorAll(".words li")].map((l) => l.textContent)`);
    await this.click("Ya las anoté");
    for (const l of await this.js(`return [...document.querySelectorAll("label")].map((l) => l.textContent)`)) {
      await this.type(l, phrase[Number(l.match(/\d+/)[0]) - 1]);
    }
    await this.click("Crear identidad");
    if (password) {
      await this.type("Contraseña", password);
      await this.type("Repite la contraseña", password);
      await this.shot("2-contrasena");
      await this.click("Continuar");
    }
    await this.sees("Todavía no hay conversaciones");
    return phrase.join(" ");
  }
}
