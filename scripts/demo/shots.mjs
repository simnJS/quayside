// Pictures of the README, from the demo machine (scripts/demo/run.sh): docs/images/<name>-{light,dark}.webp
//   npm i --no-save playwright-core sharp && scripts/demo/run.sh shots [name…]
import { mkdir } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";
import sharp from "sharp";

const HUB = "https://hub.example.com";
const OUT = fileURLToPath(new URL("../../docs/images/", import.meta.url));
const only = process.argv.slice(2);
const SHOTS = {
  home: { path: "/" },
  services: { path: "/admin/services" },
  stacks: { path: "/admin/stacks" },
  stack: { path: "/admin/stacks/wiki", act: (p) => p.getByRole("tab", { name: "compose.yaml" }).click() },
  // Through the tab: its data then comes from /api/page, corrected in `invented`
  monitoring: { path: "/admin/users", act: (p) => p.getByRole("link", { name: "Monitoring" }).click() },
  users: { path: "/admin/users" },
  mail: { path: "/mail", act: async (p) => { await p.getByText("Photos of the open day").first().click(); await p.getByText("The ones with the kites").first().waitFor(); } },
  files: { path: "/files" },
};

// The certificates are self-signed and *.example.com exists only here
const browser = await chromium.launch({ channel: "chrome", args: [`--host-resolver-rules=MAP *.example.com:443 127.0.0.1:${process.env.PORT ?? 8443}`] });

/** Runs in the page. The agent measures the computer that runs the demo: its figures give way to those of seed.py's machine */
function invented() {
  const real = window.fetch;
  window.fetch = async (input, init) => {
    const url = String(input?.url ?? input);
    if (url.includes("/api/action/metricsSnapshot")) return new Promise(() => {});
    const response = await real(input, init);
    const page = /\/api\/page\?.*monitoring/.test(url);
    if (!page && !url.includes("/api/action/metricsSeries")) return response;
    const body = await response.json();
    const GiB = 2 ** 30;
    const machine = (series) => {
      const total = series.columns.indexOf("mem_total");
      if (total >= 0) series.rows = series.rows.filter((r) => r[total] === 8 * GiB);
    };
    if (!page) {
      machine(body);
      return Response.json(body);
    }
    const { initialSeries, initialSnapshot: now } = body.data;
    machine(initialSeries);
    now.cores = 4;
    Object.assign(now.host, { cpu: 9.4, load1: 0.62, mem_used: 2.3 * GiB, mem_total: 8 * GiB, disk_used: 41 * GiB, disk_total: 160 * GiB, net_rx: 182e3, net_tx: 455e3 });
    return Response.json(body);
  };
}

async function open(theme) {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, locale: "en-US", colorScheme: theme, viewport: { width: 1280, height: 800 }, deviceScaleFactor: 2, reducedMotion: "reduce" });
  await ctx.addInitScript((t) => localStorage.setItem("theme", t), theme);
  // The hub checks each service at its public address, which these invented sites do not have
  await ctx.route("**/api/status/*", (r) => r.fulfill({ json: { up: true, code: 200, ms: 12 + (r.request().url().length % 9) } }));
  await ctx.addInitScript(invented);
  const page = await ctx.newPage();
  page.setDefaultTimeout(15_000);
  return page;
}

async function signIn(page) {
  await page.goto(`${HUB}/login`);
  await page.waitForLoadState("networkidle");
  if (!(await page.locator("[name=username]").count())) await page.locator("a,button").filter({ hasText: /sign in|continue/i }).first().click();
  await page.fill("[name=username]", "alex");
  await page.fill("[name=password]", "correct-horse-battery");
  await page.keyboard.press("Enter");
  await page.waitForURL(`${HUB}/**`);
}

async function save(page, name, theme) {
  await sharp(await page.screenshot()).webp({ quality: 82, effort: 6 }).toFile(`${OUT}${name}-${theme}.webp`);
}

/** A few files on the Files page: drawings made here, and texts */
async function upload(page) {
  await page.goto(`${HUB}/files`);
  await page.waitForLoadState("networkidle");
  if (await page.getByText("open-day-kites").count()) return;
  const art = (a, b, shape) => sharp(Buffer.from(`<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="800"><defs><linearGradient id="g" x2="1" y2="1"><stop stop-color="${a}"/><stop offset="1" stop-color="${b}"/></linearGradient></defs><rect width="1200" height="800" fill="url(#g)"/>${shape}</svg>`)).png().toBuffer();
  const kite = (x, y, s, c) => `<path d="M${x} ${y - s}l${s * 0.7} ${s}-${s * 0.7} ${s * 1.4}-${s * 0.7}-${s * 1.4}z" fill="${c}"/>`;
  const file = (name, mimeType, buffer) => ({ name, mimeType, buffer });
  await page.setInputFiles("input[type=file]", [
    file("opening-hours.md", "text/markdown", Buffer.from("# Opening hours\n\n| Day | Hours |\n|---|---|\n| Monday to Friday | 9:00 to 18:00 |\n| Saturday | 10:00 to 16:00 |\n")),
    file("inventory.csv", "text/csv", Buffer.from("item,quantity\nshelves,12\nlamps,30\nkites,8\n")),
    file("workshop-plan.png", "image/png", await art("#0f766e", "#164e63", '<g fill="none" stroke="#ccfbf1" stroke-width="10"><path d="M160 140h880v520H160zM620 140v300M160 440h300M760 440h280"/></g>')),
    file("autumn-hills.png", "image/png", await art("#fdba74", "#be123c", '<circle cx="860" cy="250" r="95" fill="#fff7ed"/><path d="M0 560q300-220 600 0t600-40v280H0z" fill="#7c2d12"/><path d="M0 660q300-140 620 10t580-50v180H0z" fill="#431407"/>')),
    file("open-day-kites.png", "image/png", await art("#7dd3fc", "#1d4ed8", kite(330, 300, 150, "#fde047") + kite(700, 220, 110, "#fb7185") + kite(930, 430, 130, "#f8fafc"))),
  ]);
  await page.getByText("open-day-kites").first().waitFor();
  await page.waitForTimeout(1500);
}

await mkdir(OUT, { recursive: true });
await Promise.all(["light", "dark"].map(async (theme, i) => {
  const page = await open(theme);
  if (!only.length || only.includes("sign-in")) {
    await page.goto("https://id.example.com/login?force=1");
    await page.waitForLoadState("networkidle");
    await save(page, "sign-in", theme);
  }
  await signIn(page);
  if (i === 0) await upload(page);
  for (const [name, { path, act }] of Object.entries(SHOTS)) {
    if (only.length && !only.includes(name)) continue;
    await page.goto(HUB + path);
    await page.waitForLoadState("networkidle", { timeout: 6000 }).catch(() => {}); // live pages keep a connection open
    if (act) await act(page);
    if (name === "files") await page.getByText("open-day-kites").first().waitFor();
    await page.mouse.move(0, 0);
    await page.waitForTimeout(800);
    await save(page, name, theme);
  }
}));
await browser.close();
