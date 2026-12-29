#!/usr/bin/env node

import * as Acme from "./acme.mjs"

try {
	const ACME_URL = "https://auth.acme-dns.io";
	const STORAGE_PATH = "/opt/hana/var/acmedns.json";
	const ALLOW_FROM = ["1.2.3.4/32", "::1/128"]; // change me, ideally to your server's address only
	
	// create API & credentials storage client
	const client = new Acme.Client({
		url: ACME_URL,
		path: STORAGE_PATH,
		allowFrom: ALLOW_FROM,
		verbose: process.env.CERTBOT_VERBOSE === "yes",
	});
	
	const domain = await client.certBotIdentifier;
	const value = await domain.updateCertBotValidationTxt();
	process.exit(0);
} catch (e) {
	if (e instanceof Acme.AcmeError) {
		console.error(...e.description);
	} else {
		console.error(e);
	}
	process.exit(1);
}
