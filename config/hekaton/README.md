# HEKATON configuration examples

The files belong in `/etc/titan/tunnels/`, but do not write them by hand: they contain the keys of both servers, which
`titan create` makes and pairs. The examples show what the result looks like. Commands that create exactly these:

    # Iran server 203.0.113.2: users on 443 and 8443 (TCP), DNS on 53 (UDP)
    titan create --transport hekaton --role iran --port 7000 --forward 443,8443,53/udp
    # foreign server 198.51.100.2, token from the first command
    titan create --transport hekaton --role foreign --server 203.0.113.2 --port 7000 --token -

Change settings with `titan set hekaton-1 KEY=VALUE`, for example `max_connections=4000`.
