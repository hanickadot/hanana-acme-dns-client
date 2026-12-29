# Hanana 🍌 ACME DNS JS client

I was upset of constant failings of automated renewals on my server, so I modified wrote my own DNS hook for updating DNS values using public [auth.acme-dns.io](https://auth.acme-dns.io) server (which implements [acme-dns](https://github.com/acme-dns/acme-dns)).

## How to use it?

1) Register all your domains you want to do the DNS check:

	```sh
	./acme.mjs --path=CREDENTIALS.json --register=DOMAIN [--allow-from="1.2.3.4/32"]
	```

	* `--path=CREDENTIALS.json` points to file with authentication credentials (you just need a writable path, it will be created for you automatically, you just need to keep the file stored).
	* `--register=DOMAIN` gives the utility name of your domain or wildcard domain (`--register=*.DOMAIN`), for each will be created a new service account (on the acme-dns service).
	* `--allow-from="IP/PREFIX"` allows you to limit IPs from which the DNS record will be possible to update (so even if someone guess your token from `CREDENTIALS.json` they won't be able to change it). This argument can be used multiple times, so you can provide multiple ip prefixes, also IPv6 works too (example: `--allow-fro="::1/128"`).
	* `--url=PATH` allows you to use alternative acme-dns implementation by providing its auth path (example: `--url=https://auth.hanana.banana`)

2) update DNS records on your domains to match what the first step printed, the records will look somehow like this:

	```dns
	_acme-challenge CNAME __12345678-90ab-cdef-0123-4567890abcde__.auth.acme-dns.io
	```

3) brew a tea, and wait 15-20 minutes, depending on your DNS provider, you will need more cups.

4) modify [`hook.mjs`](./hook.mjs) and change `STORAGE_PATH` and `ALLOW_FROM` variables to match yours `--path=CREDENTIALS.json` and `--allow-from="1.2.3.4/32"` from the first step.

5) setup `certbot` and run manual renewal with `--manual-auth-hook`, where `PATH` is this repository path on your system and each `-d DOMAIN` matches the `--register=DOMAIN` from the first step.

	```sh
	certbot certonly --manual --manual-auth-hook PATH/hook.mjs --preferred-challenges dns -d hanana.banana.domain
	```

6) Setup `certbot` to be run periodically using crond / launchctl / systemctl, exactly you need:

	```sh
	/usr/local/bin/certbot renew -q
	```

	For launchctl you can use [my own configuration file attached](./org.eff.certbot.renew.plist) in this repository.

7) That's all, you can enjoy TLS on your server without much hassle, if you want, [let me know](https://bsky.app/profile/hanicka.net) if this tool helped you, I will love it.


