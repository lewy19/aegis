const { spawn } = require("node:child_process");
const net = require("node:net");
const raw = process.env.DASHBOARD_FRONTEND_BIND || "127.0.0.1";
if (net.isIP(raw) !== 4) throw new Error("DASHBOARD_FRONTEND_BIND must be a literal IPv4 address.");
const octets = raw.split(".").map(Number);
const loopback = octets[0] === 127;
const tailscale = octets[0] === 100 && octets[1] >= 64 && octets[1] <= 127;
if (!loopback && !tailscale && process.env.DASHBOARD_ALLOW_PUBLIC !== "true")
  throw new Error("Public frontend bind refused. Use localhost/Tailscale or DASHBOARD_ALLOW_PUBLIC=true.");
if (!loopback && !tailscale) console.warn("WARNING: Aegis dashboard frontend is bound to a public interface.");
const mode = process.argv[2] === "dev" ? "dev" : "start";
const child = spawn("node_modules/.bin/next", [mode, "--hostname", raw], { stdio: "inherit", shell: process.platform === "win32" });
child.on("exit", code => process.exit(code ?? 1));
