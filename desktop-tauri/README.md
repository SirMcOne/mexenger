# mexenger para escritorio

App para Linux y Windows con Tauri v2. El núcleo, las claves y los archivos se quedan en el proceso principal; la ventana solo dibuja. Las reglas están en la [especificación, §5](../docs/specs/04-nucleo-rust-y-clientes.md#5-desktop-windows-y-linux).

| Archivo | Contenido |
|---|---|
| `src/commands.rs` | Todo lo que la ventana puede pedir |
| `src/session.rs` | Abre el núcleo y lo mantiene conectado |
| `src/key.rs` | Clave de la base: almacén del sistema o contraseña |
| `src/files.rs`, `src/images.rs` | Archivos elegidos y recibidos, e imágenes |
| `src/desktop.rs` | Ventana, bandeja, avisos y enlaces |
| `ui/` | Interfaz, sin dependencias ni paso de compilación |

## Compilar

En Debian o Ubuntu, además de Rust:

```bash
sudo apt install libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev
```

```bash
cargo run -p mexenger-desktop
```

Esta versión de desarrollo admite un relay `http` en el mismo equipo, como el del [README principal](../README.md). La de publicación exige `https`.

Los paquetes se crean con la herramienta de Tauri, desde esta carpeta:

```bash
npx @tauri-apps/cli@2 build --bundles deb,appimage
```

En Windows, `--bundles msi,nsis`. El identificador `mexenger.desktop` es provisional: cambiarlo cambia la carpeta de datos.

## Datos

Están en `~/.local/share/mexenger.desktop` o `%LOCALAPPDATA%\mexenger.desktop`. Copiar esa carpeta a otro equipo no sirve: la clave está en el almacén del sistema. Para eso está la copia de seguridad.

## Pruebas

```bash
cargo test -p mexenger-desktop
```

La prueba completa maneja la app real por WebDriver contra un relay real. Necesita Go, Node 22, `xvfb`, `webkit2gtk-driver`, `dbus` y `gnome-keyring`:

```bash
node --test desktop-tauri/tests/app.test.mjs
```

Con `MX_SHOTS=carpeta` guarda capturas.
