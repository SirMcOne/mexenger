# App Android

Kotlin y Compose sobre `core-rs`. Android 9 (API 28) o posterior.

> `com.app` es un identificador provisional: hay que cambiarlo antes de publicar.

## Compilar

Hacen falta JDK 17 o posterior, Go, Rust, el SDK de Android 36 y el NDK `28.2.13676358`. Una sola vez:

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
```

```bash
cargo install cargo-ndk --version 4.1.2 --locked
```

Después, desde esta carpeta:

```bash
./gradlew :app:installDebug -Pmx.abis=arm64-v8a
```

La primera compilación tarda varios minutos: incluye OpenSSL y SQLCipher.

## Probar con un relay local

La versión de depuración admite `http` hacia el propio teléfono. Con el relay en el puerto 8080 de tu equipo:

```bash
adb reverse tcp:8080 tcp:8080
```

En la app, usa `http://127.0.0.1:8080`. El relay debe arrancar con `-host 127.0.0.1:8080`.

## Avisos

Sin configurar nada, la app sincroniza al abrirse y cada 15 minutos o más. Para recibir avisos al momento:

- **UnifiedPush:** instala un distribuidor, como ntfy, y elígelo en Ajustes. No necesita servidor propio de avisos.
- **FCM:** crea un proyecto en Firebase, copia los valores de `google-services.json` a `gradle.properties` (`mx.fcm.*`), pon en marcha la [pasarela](../relay-go/README.md#avisos) y escribe su URL en `mx.pushGateway`.

## Pruebas

```bash
./gradlew :app:testDebugUnitTest :app:lintDebug
```

Ejecutan la app en la JVM con el núcleo nativo y un relay real.

La prueba instrumentada comprueba en un dispositivo la biblioteca nativa, el Keystore y un chat en vivo. Necesita la app recién instalada y el relay local del apartado anterior. **Desinstala después la app, y con ella sus datos:** úsala en un teléfono sin una identidad que quieras conservar.

```bash
./gradlew :app:connectedDebugAndroidTest -Pmx.abis=arm64-v8a
```
