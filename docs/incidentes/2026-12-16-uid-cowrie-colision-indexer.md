# Hallazgo — El UID de la imagen de Cowrie coincidía con el del indexer de Wazuh

**Fecha:** 2026-12-16 · **Sistema:** St4t10n · **Impacto:** ninguno (detectado antes de arrancar el contenedor) · **Gravedad potencial:** alta

## Qué se observó

Al preparar los directorios del volumen de Cowrie con el UID que usa la imagen oficial:

```bash
sudo chown -R 999:999 /opt/cowrie/var
ls -la /opt/cowrie
# drwxr-xr-x 4 wazuh-indexer systemd-journal 4096 ... var
```

Se pidió `999:999` y el sistema mostró **`wazuh-indexer`** y **`systemd-journal`**.

## Por qué es grave

- Linux guarda en los ficheros **números**, no nombres. En este host, el UID 999 pertenece al usuario del indexer de Wazuh y el GID 999 al grupo que puede leer todos los logs del sistema.
- Docker, sin espacios de nombres de usuario, **no traduce identificadores**: el UID 999 dentro del contenedor es el UID 999 del host.
- Un atacante que escapase de Cowrie no aparecería como un usuario sin poder. Aparecería como **`wazuh-indexer`**, con acceso a los datos del SIEM, y en el grupo que lee todos los logs. Podría manipular las pruebas en el sistema que debía registrarlas.

## Solución

Usuario dedicado sin shell ni carpeta personal, y el contenedor ejecutado con su número:

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin cowrie
id cowrie                                   # uid=995(cowrie) gid=987(cowrie)
sudo chown -R cowrie:cowrie /opt/cowrie/var
```

```yaml
# docker-compose.yml
user: "995:987"
```

Con este cambio, una fuga solo daría acceso a los ficheros de `cowrie` y a lo legible por todos. Los datos de Wazuh (root/`wazuh`, permisos 750/660) y los logs del sistema quedan fuera de su alcance.

## Lección

Antes de montar volúmenes de un contenedor, comprobar **a quién pertenece en el host** el UID con el que corre la imagen (`getent passwd <uid>`). Los números de usuario por debajo de 1000 se reparten por orden de instalación, así que el mismo número significa cosas distintas en cada máquina.

Alternativa más completa, no aplicada aquí por ser un único contenedor: `userns-remap` en el demonio de Docker, que traduce todos los UID de los contenedores a un rango alto y sin privilegios en el host.

**Ejemplo.** Con el UID de `wazuh-indexer`, un atacante que escapase del contenedor podría acceder a los datos del SIEM: por ejemplo, borrar las alertas de su propia intrusión para que no quede rastro. Por eso Cowrie corre con un usuario propio y sin privilegios, que no puede tocar los datos de Wazuh.

## Bibliografía

- Docker. *Isolate containers with a user namespace*. https://docs.docker.com/engine/security/userns-remap/
- Cowrie. *Dockerfile oficial* (`USER 999:999`). https://github.com/cowrie/cowrie/blob/main/docker/Dockerfile
