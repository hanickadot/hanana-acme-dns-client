#!/usr/bin/env node

import fs from 'node:fs/promises';
import dns from 'node:dns/promises';
import { pathToFileURL } from 'node:url';

const userAgent = "HananaAcmeApiClient/v1.0";

export class AcmeError extends Error {
	#detail = undefined;
	constructor(message, detail = undefined) {
		super(message);
		this.#detail = detail;
	}
	get detail() {
		return this.#detail;
	}
	static throwException(message, detail = undefined) {
		throw new AcmeError(message, detail);
	}
	get description() {
		const output = [this.message];
		if (this.#detail) output.push(this.#detail);
		return output;
	}
};

export class Domain {
	#prefix = undefined;
	#name = undefined;
	#suffix = undefined;
	constructor(name, prefix = "_acme-challenge.", suffix = "") {
		this.#name = name;
		this.#prefix = prefix;
		this.#suffix = suffix;
	}
	get hostname() {
		return `${this.#prefix}${this.#name}${this.#suffix}`;
	}
	get prefix() {
		return this.#prefix;
	}
	get name() {
		return this.#name;
	}
	get prefix() {
		return this.#suffix;
	}
	get txt() {
		return dns.resolveTxt(this.hostname);
	}
	get cname() {
		return dns.resolveCname(this.hostname);
	}
};

export async function queryTXT(hostname, prefix = "_acme-challenge.") {
	return await dns.resolveTxt(`${prefix}${hostname}`);
}

export async function queryCNANE(hostname, prefix = "_acme-challenge.") {
	return await dns.resolveCname(`${prefix}${hostname}`);
}

class ApiClient {
	#url = undefined;
	constructor(url) {
		this.#url = url;
	}
	get url() {
		return this.#url;
	}
	async registerAccount(allowFrom = []) {
		if (!(allowFrom instanceof Array)) {
			throw new AcmeError("allowFrom must be an array", {allowFrom});
		}

		const response = await fetch(`${this.url}/register`, {
			method: "POST", 
			body: JSON.stringify({allowfrom: allowFrom}), 
			headers: {
				"User-Agent": userAgent,
				"Content-Type": "application/json; charset=utf-8"
			},
		});
		
		if (!response.ok) {
			throw new AcmeError("call to /register failed", {response});
		}
		return await response.json();
	}
	
	static isValidBase64Challenge(value) {
		try {
			const binary = Buffer.from(value, 'base64url');
			return binary.length === 32;
		} catch (e) {
			return false;
		}
	}
	
	async updateTxtRecord(account, value) {
		if (!ApiClient.isValidBase64Challenge(value)) {
			throw new AcmeError("/txt record is not result of base64url(sha256(challenge))", {value});
		}

		const response = await fetch(`${this.url}/update`, {
			method: "POST",
			body: JSON.stringify({
				subdomain: account.subdomain,
				txt: value
			}),
			headers: {
				"X-Api-User": account.username, 
				"X-Api-Key": account.password,
				"Content-Type": "application/json; charset=utf-8"
			}
		});
		
		if (!response.ok) {
			throw new AcmeError("call to /update failed", {response});
		}
		
		return await response.json();
	}
};

export class AuthStorageInterface {
	constructor() {
		// do nothing
	}
	readAccount(id) {
		throw new AcmeError("AuthStorageInterface.readAccount(id) unimplemented", this);
	}
	writeAccount(id, payload) {
		throw new AcmeError("AuthStorageInterface.writeAccount(id, payload) unimplemented", this);
	}
};

export class StaticAuthStorage extends AuthStorageInterface {
	#data = undefined;
	constructor(data) {
		super();
		this.#data = data;
	}
	readAccount(id) {
		return this.#data[id] ?? AcmeError.throwException(`no account '${id}' in a readonly authentication storage`);
	}
	writeAccount(id, payload) {
		throw new AcmeError(`unable to create an account in a readonly authentication storage`);
	}
};

export class AuthStorage extends AuthStorageInterface {
	#path = undefined;
	#fd = undefined;
	#content = undefined;
	#allowOverwrite = false;
	static async #openOrCreateFile(path) {
		return await fs.open(path, fs.constants.O_RDWR | fs.constants.O_CREAT);
	}
	constructor(path, allowOverwrite = false) {
		if (path === undefined) {
			throw new AcmeError("you need to provide path for account credentials storage");
		}
		super();
		this.#path = path;
		this.#fd = AuthStorage.#openOrCreateFile(path);
		this.#allowOverwrite = allowOverwrite;
	}
	async #fileDescriptor() {
		if (this.#fd instanceof Promise) {
			this.#fd = await this.#fd;
		}
		return this.#fd;
	}
	async #readAll() {
		const fd = await this.#fileDescriptor();
		const str = await fd.readFile({encoding: "utf-8"});
		if (str === "") {
			return {};
		}
		try {
			return JSON.parse(str)
		} catch (e) {
			throw new AcmeError("unable to parse JSON file with authentication data", {path: this.#path});
		}
	}
	async #writeAll(content) {
		const fd = await this.#fileDescriptor();
		await fd.truncate(0);
		await fd.write(JSON.stringify(content, null, "  "), 0, {encoding: "utf-8"});
		this.#content = undefined;
	}
	async #getContent() {
		return this.#content ??= await this.#readAll();
	}
	get content() {
		return this.#getContent();
	}
	async readAccount(id) {
		if (id === undefined) {
			throw new AcmeError("no account id provided (for read)");
		}
		return (await this.content)[id];
	}
	async writeAccount(id, account) {
		if (id === undefined) {
			throw new AcmeError("no account id provided (for write)");
		}
		if (!(account instanceof Object)) {
			throw new AcmeError("account payload must be an object");
		}
		const data = await this.content;
		if (data[id] !== undefined && this.#allowOverwrite !== true) {
			throw new AcmeError("account already exists", {id});
		}
		data[id] = account;
		await this.#writeAll(data)
		return account;
	}
};

export class NonAuthenticatedClient {
	#domain = undefined;
	constructor(domainName) {
		this.#domain = new Domain(domainName)
	}
	get domain() {
		return this.#domain;
	}
};

const milliseconds = (ms) => new Promise((f) => setTimeout(f, ms));

export class AuthenticatedClient extends NonAuthenticatedClient {
	#payload = undefined;
	#apiClient = undefined;
	#logger = undefined;
	
	#checkAllowedIPMismatch(requestedIPs) {
		console.assert(requestedIPs instanceof Array || requestedIPs === undefined, "requestedIPs must be array or undefined", {requestedIPs});
		const existing = this.allowedIPs;
		
		const requested = requestedIPs === undefined ? undefined : requestedIPs.toSorted();
		if (JSON.stringify(existing) === JSON.stringify(requested)) {
			return undefined;
		} 
		// mismatch
		console.error("mismatch", {existing, requested});
		throw new AcmeError(`not matching .allowfrom for '${this.domain.name}' account`, {existing, requested});
	}
	
	constructor(domainName, payload, apiClient, logger, allowFromRequested) {
		super(domainName);
		this.#payload = payload;
		this.#apiClient = apiClient;
		this.#logger = logger;
		this.#checkAllowedIPMismatch(allowFromRequested);
	}
	get allowedIPs() {
		return this.#payload.allowfrom.toSorted();
	}
	get acmeDomainName() {
		return this.#payload.fulldomain;
	}
	get cname() {
		return this.domain.cname;
	}
	get txt() {
		return this.domain.txt.then(values => values.flat());
	}
	async checkCNAME(useThrow = false) {
		const values = await this.cname;
		if (!values.includes(this.acmeDomainName)) {
			if (!useThrow) {
				return false;
			}
			const hint = `${this.domain.prefix} CNAME ${this.acmeDomainName}`;
			throw new AcmeError("DNS CNAME is not pointed correctly", {hostname: this.domain.hostname, values, expected: this.#payload, hint});
		}
		this.#logger?.(`< ${this.domain.hostname} points with CNAME to ${this.acmeDomainName}`);
		return true;
	}
	async checkTxtOrWait(expected, numberOfAttempts = 5, baseWait = 1500, useThrow = false) {
		let wait = baseWait;
		let attempt = 1;
		for (;;) {
			const values = await this.txt;
			if (values.includes(expected)) {
				this.#logger?.(`+ attempt ${attempt} succeed, TXT ${this.domain.hostname} contains expected value`);
				return true;
			}
			
			if (attempt < numberOfAttempts) {
				this.#logger?.(`| attempt ${attempt} / ${numberOfAttempts} failed, waiting ${wait/1000}sec...`);
				await milliseconds(wait);
				attempt++;
				wait *= 2;
				continue;
			}
			
			this.#logger?.(`! last attempt failed, failing...`);
			if (useThrow) {
				throw new AcmeError("DNS TXT doesn't contains expected value", {hostname: this.domain.hostname, values, expected});
			}
			return false;
		}
	}
	async checkTxt(expected, useThrow = false) {
		const values = await this.txt;
		if (!values.includes(expected)) {
			if (!useThrow) {
				return false;
			}
			throw new AcmeError("DNS TXT doesn't contains expected value", {hostname: this.domain.hostname, values, expected});
		}
		this.#logger?.(`< ${this.domain.hostname} has TXT record containing expected value`);
		return true;
	}
	async updateTxt(value) {
		this.#logger?.(`> checking if CNAME of '${this.domain.hostname}' points to '${this.acmeDomainName}'`);
		await this.checkCNAME(true);
		this.#logger?.(`| setting TXT of '${this.domain.hostname}' to '${value}' ...`);
		const response = (await this.#apiClient.updateTxtRecord(this.#payload, value));
		this.#logger?.(`> checking if TXT of '${this.domain.hostname}' got the new value`);
		await this.checkTxtOrWait(response.txt, 5, 1500, true);
		return true;
	}
	updateCertBotValidationTxt() {
		return this.updateTxt(process.env.CERTBOT_VALIDATION ?? AcmeError.throwException("CERTBOT_VALIDATION is missing"));
	}
	set txt(value) {
		return this.updateTxt(value);
	}
};

export class Client {
	#storage = undefined;
	#apiClient = undefined;
	#allowFrom = undefined;
	#verbose = false;
	constructor({path = undefined, url = "https://auth.acme-dns.io", allowFrom = [], allowAccountOverwrite = false, verbose = false, storage = undefined} = {}) {
		this.#storage = storage ?? new AuthStorage(path, allowAccountOverwrite);
		this.#apiClient = new ApiClient(url);
		this.#allowFrom = allowFrom;
		this.#verbose = verbose === true;
	}
	set verbose(value) {
		this.#verbose = (value === true);
	}
	get verbose() {
		return this.#verbose;
	}
	#log(...args) {
		if (this.#verbose) {
			console.log(...args);
		}
	}
	#createAuthenticatedClient(domainName, payload, allowFrom) {
		return new AuthenticatedClient(domainName, payload, this.#apiClient, this.#log.bind(this), allowFrom ?? this.#allowFrom);
	}
	static normalizeName(domainName) {
		if (domainName === undefined) {
			return undefined;
		}
		console.assert(typeof domainName === "string" || domainName instanceof String, "domainName must be a string");
		if (domainName.startsWith("*.")) {
			domainName = domainName.substring(2);
		}
		if (domainName.endsWith(".")) {
			domainName = domainName.substring(0, domainName.length - 1);
		}
		return domainName;
	}
	async maybeGet(domainName, allowFrom = undefined) {
		const existing = (await this.#storage.readAccount(domainName));
		if (existing === undefined) {
			return undefined;
		}
		return this.#createAuthenticatedClient(domainName, existing, allowFrom);
	}
	async register(domainName, allowFrom = undefined) {
		const registered = await this.#apiClient.registerAccount(allowFrom ?? this.#allowFrom);
		const registeredAndStored = (await this.#storage.writeAccount(domainName, registered));
		return this.#createAuthenticatedClient(domainName, registeredAndStored, allowFrom);
	}
	async get(domainName, allowFrom = undefined) {
		return (await this.maybeGet(domainName, allowFrom)) 
			?? AcmeError.throwException(`not existing account '${domainName}'`);
	}
	async getOrRegister(domainName, allowFrom = undefined) {
		return (await this.maybeGet(domainName, allowFrom)) 
			?? (await this.register(domainName, allowFrom)) 
			?? AcmeError.throwException(`unable to get or register account '${domainName}'`);
	}
	async domain(domainName, allowFrom = undefined) {
		if (domainName === undefined) {
			throw new AcmeError("domainName is undefined")
		}
		return await this.getOrRegister(domainName, allowFrom);
	}
	get certBotIdentifier() {
		return this.domain(Client.normalizeName(process.env.CERTBOT_IDENTIFIER) ?? AcmeError.throwException("CERTBOT_IDENTIFIER is missing"));
	}
};

// if run directly and not as a library
const module_url = import.meta.url;
const process_executable = pathToFileURL(process.argv[1]).href;

if (module_url === process_executable) {
	
	const args = [...process.argv];
	args.shift(2);
	
	function get_argument(regex, group = 1) {
		console.assert(regex instanceof RegExp, "regex must be RegExp");
		for (const arg of args) {
			const tmp = regex.exec(arg);
			if (tmp) {
				if (group !== undefined) {
					return tmp[group];
				}
				return [...tmp];
			}
		}
		return undefined;
	}
	
	function get_all_arguments(regex, group = 1) {
		console.assert(regex instanceof RegExp, "regex must be RegExp");
		return args.map(arg => {
			const tmp = regex.exec(arg);
			if (tmp === null) {
				return null;
			} 
			if (group !== undefined) {
				return tmp[group];
			}
			return [...tmp];
		}).filter(v => v !== null);
	}
	
	const options = {
		url: (get_argument(/--url=(.+)/) ?? "https://auth.acme-dns.io"),
		path: (get_argument(/--(?:credentials-)?path=(.+)/) ?? "acmedns.json"),
		allow_from: (get_all_arguments(/--allow-from=(.+)/) ?? [])
	}
	
	
	try {
		// create API & credentials storage client
		const client = new Client({
			url: options.url,
			path: options.path,
			allowAccountOverwrite: true,
			allowFrom: options.allow_from,
		});
		
		const domains = get_all_arguments(/--(?:register|domain)=(.+)/) ?? [];
		for (const identifier of domains) {
			let object = undefined;
			try {
				object = await client.maybeGet(identifier);
				if (object !== undefined) {
					console.log("> existing identifier: ", object.domain.name);
				}
			} catch (e) {
				if (e instanceof AcmeError) {
					console.log(...e.description);
				} else {
					throw e;
				}
			}
			
			if (object === undefined) {
				try {
					object = await client.register(identifier);
					console.log("> new identifier: ", object.domain.name);
				} catch (e) {
					if (e instanceof AcmeError) {
						console.log(...e.description);
						continue;
					} else {
						throw e;
					}
				}
			}
			
			console.assert(object !== undefined, "account should existing");
			
			if (!await object.checkCNAME(false)) {
				console.log(`set CNAME DNS record '${object.domain.hostname}' pointing to '${object.acmeDomainName}'`);
			}
			continue;
		}
		process.exit(0);
	} catch (e) {
		if (e instanceof AcmeError) {
			console.error(...e.description);
		} else {
			console.error(e);
		}
		process.exit(1);
	}
	
}
