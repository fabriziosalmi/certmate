#!/usr/bin/env node
const { Server } = require("@modelcontextprotocol/sdk/server/index.js");
const { StdioServerTransport } = require("@modelcontextprotocol/sdk/server/stdio.js");
const {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} = require("@modelcontextprotocol/sdk/types.js");
// `fetch` is global from Node 18 and package.json requires >= 20, so there is
// no node-fetch import here. Do not add one back: node-fetch 3.x is ESM-only
// and this file is CommonJS. See #348 for why bumping it was rejected in
// favour of removing it.
//
// The responses below are read with `.ok`, `.status`, `.json()` and `.text()`
// only — identical across implementations. `.body` as a Node stream,
// `.buffer()`, and the `timeout`/`agent` options are where they differ, so
// reach for any of those and this note stops applying.
const { randomUUID } = require("crypto");

// Stable id for this agent process, sent on every CertMate call so the audit
// trail can group an agent session's actions. It is an INFORMATIONAL claim:
// CertMate derives the trustworthy actor identity from the authenticated API
// key, never from this header. Override via CERTMATE_AGENT_SESSION (e.g. to
// correlate with an external orchestrator's run id).
const AGENT_SESSION = process.env.CERTMATE_AGENT_SESSION || randomUUID();
const AGENT_ID = process.env.CERTMATE_AGENT_ID || "certmate-mcp-server";

// The version the server reports is package.json's, so the two cannot drift:
// npm publishes whatever package.json says, and a client asking the server
// which version it runs must get the same answer.
const { version: SERVER_VERSION } = require("./package.json");

const server = new Server({
  name: "certmate-mcp-server",
  version: SERVER_VERSION
}, {
  capabilities: {
    tools: {}
  }
});

server.setRequestHandler(ListToolsRequestSchema, async () => {
  return {
    tools: [
      {
        name: "certmate_list_certificates",
        description: "List all configured certificates on the CertMate instance, including their expiry, status, and domains.",
        inputSchema: { type: "object", properties: {} }
      },
      {
        name: "certmate_create_certificate",
        description: "Create a new TLS certificate for a specified domain. Give name for a second certificate for a domain that already has one. Issuance runs asynchronously: the call returns a job_id (HTTP 202) to poll with certmate_get_job.",
        inputSchema: {
          type: "object",
          properties: {
            domain: { type: "string", description: "The primary domain name for the certificate (e.g. example.com)" },
            name: { type: "string", description: "Optional. A name for the certificate apart from its domain (e.g. internal.example.com): it is issued for domain, and every later tool call takes the name. Needs API contract 2.61; an older server is refused before anything is sent, since it would ignore the name." },
            dns_provider: { type: "string", description: "The DNS provider key (optional)" },
            account_id: { type: "string", description: "The account ID for the DNS provider (optional)" },
            ca_provider: { type: "string", description: "The Certificate Authority (CA) to use (optional)" }
          },
          required: ["domain"]
        }
      },
      {
        name: "certmate_renew_certificate",
        description: "Renew an existing certificate for a domain if CertMate considers it due under its renewal policy. A certificate that is not yet due is left as it is: the job succeeds with renewed=false and nothing is issued. Runs asynchronously: the call returns a job_id (HTTP 202) to poll with certmate_get_job.",
        inputSchema: {
          type: "object",
          properties: {
            domain: { type: "string", description: "The domain name of the certificate to renew" }
          },
          required: ["domain"]
        }
      },
      {
        name: "certmate_deploy_certificate",
        description: "Manually execute all configured deployment hooks for a domain.",
        inputSchema: {
          type: "object",
          properties: {
            domain: { type: "string", description: "The domain name of the certificate to deploy" }
          },
          required: ["domain"]
        }
      },
      {
        name: "certmate_get_settings",
        description: "Retrieve the global settings and configurations of the CertMate instance.",
        inputSchema: { type: "object", properties: {} }
      },
      {
        name: "certmate_diagnostics",
        description: "Retrieve a comprehensive and sanitized diagnostic snapshot of the CertMate system.",
        inputSchema: { type: "object", properties: {} }
      },
      {
        name: "certmate_get_certificate",
        description: "Get full detail for one certificate by domain (its name): status, days until expiry, SANs, DNS/CA provider, auto-renew flag, and host (where the certificate is served: its address for an IP certificate, the host it is for when it is named apart from it, its name otherwise). Use this to decide whether a cert needs renewing (e.g. renew when days_left < 14).",
        inputSchema: {
          type: "object",
          properties: {
            domain: { type: "string", description: "The domain name (e.g. example.com)" }
          },
          required: ["domain"]
        }
      },
      {
        name: "certmate_get_job",
        description: "Poll the status of an asynchronous certificate job. certmate_create_certificate, certmate_renew_certificate and certmate_update_certificate return a job_id (HTTP 202); call this with that job_id until status is succeeded or failed (queued and running are not final).",
        inputSchema: {
          type: "object",
          properties: {
            job_id: { type: "string", description: "The job_id returned by an async create/renew/update" }
          },
          required: ["job_id"]
        }
      },
      {
        name: "certmate_download_certificate",
        description: "Download a certificate's material as JSON (fullchain, private key, chain) for a domain, so an agent can deploy it elsewhere.",
        inputSchema: {
          type: "object",
          properties: {
            domain: { type: "string", description: "The domain name" }
          },
          required: ["domain"]
        }
      },
      {
        name: "certmate_set_auto_renew",
        description: "Enable or disable automatic renewal for a single domain.",
        inputSchema: {
          type: "object",
          properties: {
            domain: { type: "string", description: "The domain name" },
            enabled: { type: "boolean", description: "true to enable auto-renew, false to disable" }
          },
          required: ["domain", "enabled"]
        }
      },
      {
        name: "certmate_list_dns_providers",
        description: "List the DNS providers supported and configured on this instance, so a create call can pass a valid dns_provider.",
        inputSchema: { type: "object", properties: {} }
      },
      {
        name: "certmate_list_dns_accounts",
        description: "List configured DNS provider accounts (credentials are masked). Pass a provider to filter; omit to list all. Use a returned account id as account_id when creating a certificate.",
        inputSchema: {
          type: "object",
          properties: {
            provider: { type: "string", description: "Optional DNS provider key to filter by (e.g. cloudflare)" }
          }
        }
      },
      {
        name: "certmate_get_activity",
        description: "Read the recent activity/audit log to diagnose what changed or what failed.",
        inputSchema: {
          type: "object",
          properties: {
            limit: { type: "integer", description: "Max entries to return (1-500, default 100)" }
          }
        }
      },
      {
        name: "certmate_delete_certificate",
        description: "Delete a certificate by domain: removes the certificate files from disk and the domain from settings. Destructive and not reversible — confirm intent before calling. Useful to clean up old or renamed certificates during migrations.",
        inputSchema: {
          type: "object",
          properties: {
            domain: { type: "string", description: "The primary domain of the certificate to delete" }
          },
          required: ["domain"]
        }
      },
      {
        name: "certmate_update_certificate",
        description: "Edit an existing certificate's coverage in place by reissuing it (no delete-and-recreate): replace its SAN domains, change its DNS-01 alias, and/or move it to another CA account. Omit sans to keep the current SAN set; pass an empty array to drop all SANs. The primary domain is the certificate's identity and cannot be changed here. Returns a job_id (HTTP 202) to poll with certmate_get_job.",
        inputSchema: {
          type: "object",
          properties: {
            domain: { type: "string", description: "The primary domain of the certificate to update" },
            sans: { type: "array", items: { type: "string" }, description: "The full replacement set of SAN domains (omit to keep the current set; [] drops all SANs)" },
            domain_alias: { type: "string", description: "The DNS-01 alias FQDN (\"\" clears it)" },
            ca_account_id: { type: "string", description: "Optional. The CA account to reissue under: an account id is that account, \"\" is the CA's default account, and omitting it keeps the account the certificate was issued under. An account the CA does not have is refused with 400. Needs API contract 2.76; an older server is refused before anything is sent, since it would ignore the account." }
          },
          required: ["domain"]
        }
      },
      {
        name: "certmate_get_certificate_file",
        description: "Download a single file from a certificate's bundle as raw PEM text (not JSON-wrapped or zipped) — e.g. fullchain.pem, privkey.pem, cert.pem, chain.pem — for direct use by web servers like HAProxy or nginx.",
        inputSchema: {
          type: "object",
          properties: {
            domain: { type: "string", description: "The domain name" },
            file: { type: "string", description: "The bundle file to fetch, e.g. fullchain.pem, privkey.pem, cert.pem, chain.pem" }
          },
          required: ["domain", "file"]
        }
      }
    ]
  };
});

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;
  const baseUrl = process.env.CERTMATE_URL || "http://localhost:8000";
  const token = process.env.CERTMATE_TOKEN;

  if (!token) {
    return {
      isError: true,
      content: [
        {
          type: "text",
          text: "Error: CERTMATE_TOKEN environment variable is not defined."
        }
      ]
    };
  }

  const headers = {
    "Authorization": `Bearer ${token}`,
    "Content-Type": "application/json",
    "X-CertMate-Agent-Session": AGENT_SESSION,
    "X-CertMate-Agent-Id": AGENT_ID
  };

  // A tool argument declared boolean in the schema arrives as whatever the
  // model wrote. "false" is a string, and a string is not a boolean.
  function requireBoolean(name, value) {
    if (typeof value !== "boolean") {
      throw new Error(`${name} must be true or false, not ${JSON.stringify(value)}`);
    }
    return value;
  }

  // Throws unless the server reports API contract `needed` ("2.61") or later.
  // A server does not refuse a field it does not know; it ignores it.
  async function requireContract(needed, field) {
    const health = await makeRequest("GET", "/health");
    const server = health && typeof health.api_contract_version === "string" ? health.api_contract_version : null;
    const [major, minor] = String(server).split(".").map(Number);
    const [wantMajor, wantMinor] = needed.split(".").map(Number);
    if (!(major > wantMajor || (major === wantMajor && minor >= wantMinor))) {
      throw new Error(`${field} needs API contract ${needed} or later, and the server reports ${server || "no contract version"}: it would ignore it`);
    }
  }

  async function makeRequest(method, path, body = null) {
    const url = `${baseUrl.replace(/\/$/, '')}${path}`;
    try {
      const response = await fetch(url, {
        method,
        headers,
        body: body ? JSON.stringify(body) : null
      });

      if (!response.ok) {
        let errText = `HTTP error ${response.status}`;
        try {
          const errBody = await response.json();
          errText += `: ${errBody.error || errBody.message || JSON.stringify(errBody)}`;
        } catch (e) {
          try {
            errText += `: ${await response.text()}`;
          } catch (e2) {
            // The body could not be read either: the status alone is the message.
          }
        }
        throw new Error(errText);
      }

      if (response.status === 204) {
        return { success: true };
      }
      return await response.json();
    } catch (error) {
      throw new Error(`Request to ${url} failed: ${error.message}`);
    }
  }

  try {
    let result;
    switch (name) {
      case "certmate_list_certificates":
        result = await makeRequest("GET", "/api/certificates");
        break;
      case "certmate_create_certificate":
        // A server before API contract 2.61 ignores `name` and would issue the
        // certificate under its domain, so it is asked first (#1149).
        if (args.name) await requireContract("2.61", "name");
        result = await makeRequest("POST", "/api/certificates/create", {
          domain: args.domain,
          name: args.name || undefined,
          dns_provider: args.dns_provider,
          account_id: args.account_id,
          ca_provider: args.ca_provider,
          // Without this the server takes the SYNCHRONOUS branch
          // (`_wants_async`, modules/api/resources.py) and blocks for the whole
          // ACME exchange — minutes on a slow DNS provider. The MCP client's
          // own timeout aborts the tool call while certbot keeps going, and no
          // job_id is ever produced, so certmate_get_job has nothing to poll.
          // The documented "create, then poll until done" loop could not run.
          async: true
        });
        break;
      case "certmate_renew_certificate":
        result = await makeRequest("POST", `/api/certificates/${encodeURIComponent(args.domain)}/renew`, { async: true });
        break;
      case "certmate_deploy_certificate":
        result = await makeRequest("POST", `/api/certificates/${encodeURIComponent(args.domain)}/deploy`);
        break;
      case "certmate_get_settings":
        result = await makeRequest("GET", "/api/settings");
        break;
      case "certmate_diagnostics":
        result = await makeRequest("GET", "/api/diagnostics/snapshot");
        break;
      case "certmate_get_certificate":
        result = await makeRequest("GET", `/api/certificates/${encodeURIComponent(args.domain)}`);
        break;
      case "certmate_get_job":
        result = await makeRequest("GET", `/api/certificates/jobs/${encodeURIComponent(args.job_id)}`);
        break;
      case "certmate_download_certificate":
        result = await makeRequest("GET", `/api/certificates/${encodeURIComponent(args.domain)}/download?format=json`);
        break;
      case "certmate_set_auto_renew":
        // The tool schema says boolean, but nothing enforces a schema on the
        // way in: a model that writes "false" would otherwise send a string,
        // which the server now refuses — and which older servers read as true.
        result = await makeRequest("PUT", `/api/certificates/${encodeURIComponent(args.domain)}/auto-renew`, {
          enabled: requireBoolean("enabled", args.enabled)
        });
        break;
      case "certmate_list_dns_providers":
        result = await makeRequest("GET", "/api/settings/dns-providers");
        break;
      case "certmate_list_dns_accounts":
        result = await makeRequest("GET", args.provider
          ? `/api/dns/${encodeURIComponent(args.provider)}/accounts`
          : "/api/dns/accounts");
        break;
      case "certmate_get_activity":
        result = await makeRequest("GET", `/api/activity?limit=${encodeURIComponent(args.limit || 100)}`);
        break;
      case "certmate_delete_certificate":
        result = await makeRequest("DELETE", `/api/certificates/${encodeURIComponent(args.domain)}`);
        break;
      case "certmate_update_certificate": {
        // Same reasoning as create/renew: without `async` the server reissues
        // inline and the tool call outlives the client's patience.
        const body = { async: true };
        // Omit san_domains entirely when not provided so the reissue keeps the
        // current SAN set ([] is a deliberate "drop all").
        if (Array.isArray(args.sans)) body.san_domains = args.sans;
        if (args.domain_alias !== undefined) body.domain_alias = args.domain_alias;
        // Three states, as the API has them: absent keeps the recorded account,
        // "" is the CA's default account, an id is that account. So the test is
        // for undefined, never for truthiness, which would drop the "".
        if (args.ca_account_id !== undefined) {
          if (typeof args.ca_account_id !== "string") {
            throw new Error(`ca_account_id must be a string (an account id, or "" for the CA's default account), not ${JSON.stringify(args.ca_account_id)}`);
          }
          // A server before 2.76 ignores the field and keeps the recorded
          // account, the one this parameter was given to change (#1546).
          await requireContract("2.76", "ca_account_id");
          body.ca_account_id = args.ca_account_id;
        }
        result = await makeRequest("POST", `/api/certificates/${encodeURIComponent(args.domain)}/reissue`, body);
        break;
      }
      case "certmate_get_certificate_file": {
        const fileUrl = `${baseUrl.replace(/\/$/, '')}/api/certificates/${encodeURIComponent(args.domain)}/download?file=${encodeURIComponent(args.file)}`;
        const fileResp = await fetch(fileUrl, { method: "GET", headers });
        if (!fileResp.ok) {
          let errText = `HTTP error ${fileResp.status}`;
          try { const e = await fileResp.json(); errText += `: ${e.error || e.message || JSON.stringify(e)}`; } catch (_) {}
          throw new Error(errText);
        }
        // Return the raw PEM text directly (not JSON-wrapped) so it is pasteable.
        return { content: [{ type: "text", text: await fileResp.text() }] };
      }
      default:
        throw new Error(`Unknown tool: ${name}`);
    }

    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(result, null, 2)
        }
      ]
    };
  } catch (error) {
    return {
      isError: true,
      content: [
        {
          type: "text",
          text: `Error executing ${name}: ${error.message}`
        }
      ]
    };
  }
});

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error("CertMate MCP server running on stdio");
}

main().catch((error) => {
  console.error("Fatal error in main:", error);
  process.exit(1);
});
