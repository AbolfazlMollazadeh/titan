# Going back

    titan update --rollback        # on each server, the Iran server first

puts back the version that was installed before the last upgrade, with its panel database. Configuration made since then stays, as far as the old version can read it.
If the old version does not start, the present one is put back.

## If there are tunnels the old version does not know

TITAN UDP, ESP and Raw TCP tunnels mean nothing to 0.1.0, Raw TCP tunnels nothing to 0.1.1, VIP tunnels nothing to 0.1.2 and older. The rollback then **refuses and names them**, before anything is changed. Two ways:

1. Delete them, then `titan update --rollback`.
2. `titan update --rollback --old-config`: back to the configuration as it was before the upgrade. The present one is put aside in `/etc/titan/before-rollback`. Tunnels,
   ports and settings made since the upgrade are not active then.

The old version does not know these either; they are ignored and work again after the next upgrade: settings under `/etc/titan/options` (mode, workers,
role, interface name, forwarding engine ...), source address pools, the change log. A GRE or IPIP tunnel whose name of the interface was changed gets its old name.

Kernel settings applied with `titan system apply` are not undone by a rollback, because they belong to the server. Take them back first: `titan system restore`.

## From a backup file

    titan backup FILE.tar.gz       # before
    titan restore FILE.tar.gz      # later, on the same or a new server with the same or a newer version

The configuration in use at that moment is kept in `/etc/titan/before-restore`.

## One tunnel only

A tunnel that was moved to another method: **Go back** on its page. A changed setting that cannot be applied is taken back by itself.
