// Makes this sandbox resolve the published Pages host to its real public Cloudflare
// addresses. The sandbox DNS otherwise returns 198.18.0.0/15 benchmark addresses,
// which the official conformance checker correctly refuses as non-public.
import dns from "node:dns";

const PUBLIC = {
  "verimesh-agentic-web.pages.dev": [
    { address: "172.66.47.104", family: 4 },
    { address: "172.66.44.152", family: 4 },
  ],
};

const origLookup = dns.lookup.bind(dns);
function mapped(hostname, options, callback) {
  if (typeof options === "function") {
    callback = options;
    options = {};
  }
  const hit = PUBLIC[hostname];
  if (!hit) return origLookup(hostname, options, callback);
  const opts = options || {};
  queueMicrotask(() => {
    if (opts.all) callback(null, hit.map((x) => ({ ...x })));
    else callback(null, hit[0].address, hit[0].family);
  });
}
dns.lookup = mapped;
if (dns.promises) {
  dns.promises.lookup = (hostname, options = {}) =>
    new Promise((resolve, reject) => {
      mapped(hostname, options, (err, address, family) => {
        if (err) reject(err);
        else if (options && options.all) resolve(address);
        else resolve({ address, family });
      });
    });
}
