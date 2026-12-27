# Finding — The UID of the Cowrie image matched that of the Wazuh indexer

**Date:** 2026-12-16 · **System:** St4t10n · **Impact:** none (detected before starting the container) · **Potential severity:** high

## What was observed

When preparing the Cowrie volume directories with the UID used by the official image:

```bash
sudo chown -R 999:999 /opt/cowrie/var
ls -la /opt/cowrie
# drwxr-xr-x 4 wazuh-indexer systemd-journal 4096 ... var
```

`999:999` was requested and the system showed **`wazuh-indexer`** and **`systemd-journal`**.

## Why it is serious

- Linux stores **numbers** in files, not names. On this host, UID 999 belongs to the Wazuh indexer user and GID 999 to the group that can read all the system logs.
- Docker, without user namespaces, **does not translate identifiers**: UID 999 inside the container is UID 999 on the host.
- An attacker escaping from Cowrie would not show up as a powerless user. They would show up as **`wazuh-indexer`**, with access to the SIEM's data, and in the group that reads all the logs. They could tamper with the evidence in the system that was supposed to record it.

## Solution

Dedicated user without a shell or home folder, and the container run with its number:

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin cowrie
id cowrie                                   # uid=995(cowrie) gid=987(cowrie)
sudo chown -R cowrie:cowrie /opt/cowrie/var
```

```yaml
# docker-compose.yml
user: "995:987"
```

With this change, an escape would only give access to `cowrie`'s files and to what is world-readable. Wazuh's data (root/`wazuh`, permissions 750/660) and the system logs remain out of its reach.

## Lesson

Before mounting a container's volumes, check **who owns on the host** the UID the image runs with (`getent passwd <uid>`). User numbers below 1000 are handed out in installation order, so the same number means different things on each machine.

A more complete alternative, not applied here because it is a single container: `userns-remap` in the Docker daemon, which translates all container UIDs to a high, unprivileged range on the host.

**Example.** With the `wazuh-indexer` UID, an attacker escaping from the container could access the SIEM's data: for example, delete the alerts of their own intrusion so that no trace is left. That is why Cowrie runs with its own unprivileged user, which cannot touch Wazuh's data.

## References

- Docker. *Isolate containers with a user namespace*. https://docs.docker.com/engine/security/userns-remap/
- Cowrie. *Official Dockerfile* (`USER 999:999`). https://github.com/cowrie/cowrie/blob/main/docker/Dockerfile
