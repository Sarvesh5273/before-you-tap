import { chromium } from "../app/node_modules/playwright/index.mjs";
import fs from "node:fs/promises";

const image = await fs.readFile(new URL("../evidence/authorized/C1-telstra.png", import.meta.url));
const font = await fs.readFile(new URL("../app/public/fonts/archivo-black-latin.woff2", import.meta.url));
const bodyFont = await fs.readFile(new URL("../app/public/fonts/space-grotesk-latin-variable.woff2", import.meta.url));
const browser = await chromium.launch({
  headless: true,
  ...(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH } : {}),
});
const page = await browser.newPage({ viewport: { width: 1440, height: 492 }, deviceScaleFactor: 1 });

await page.setContent(`<!doctype html><html><head><style>
  @font-face{font-family:Archivo;src:url(data:font/woff2;base64,${font.toString("base64")})}
  @font-face{font-family:Space;src:url(data:font/woff2;base64,${bodyFont.toString("base64")})}
  *{box-sizing:border-box}body{margin:0;background:#f3efe6;color:#171714;font-family:Space,Arial,sans-serif}
  main{height:492px;display:grid;grid-template-columns:1fr 1.15fr;gap:54px;padding:34px 42px;border-top:8px solid #ed542d;border-bottom:2px solid #171714}
  .brand{font-weight:800;letter-spacing:.10em;font-size:16px;display:flex;align-items:center;gap:10px}.brand:before{content:"↗";display:grid;place-items:center;width:28px;height:28px;color:#f3efe6;background:#171714;font-size:22px}
  .event{font:12px monospace;letter-spacing:.14em;margin:8px 0 34px 38px;color:#58564f}
  h1{font-family:Archivo,Arial Black,sans-serif;font-size:74px;line-height:.98;letter-spacing:-.055em;margin:0}h1 span{color:#ed542d}
  .promise{font-size:21px;line-height:1.3;max-width:490px;margin:18px 0 0}.rule{height:2px;background:#171714;margin:24px 0 13px;width:94%}
  .steps{display:flex;gap:24px;font:11px monospace;letter-spacing:.02em}.steps b{color:#ed542d;margin-right:5px}
  .visual{align-self:center;position:relative;padding-top:10px}.label{display:flex;justify-content:space-between;font:11px monospace;letter-spacing:.04em;margin-bottom:9px}
  figure{margin:0;background:#141411;border:2px solid #171714;box-shadow:9px 9px 0 #ed542d;padding:9px;height:320px;overflow:hidden}
  figure img{display:block;width:100%;height:288px;object-fit:cover;object-position:top;border:1px solid #44443d}
  .caption{font:10px monospace;color:#f3efe6;margin-top:6px;display:flex;justify-content:space-between}
</style></head><body><main>
<section><div class="brand">BEFORE YOU TAP</div><div class="event">BURN THE CHAT · BUILDATHON</div><h1>DON'T<br>TAP <span>BLIND.</span></h1><p class="promise">See what a suspicious page asks for—<br>before you enter anything.</p><div class="rule"></div><div class="steps"><span><b>01</b> REAL MONID EVIDENCE</span><span><b>02</b> OPENUI, COMPOSED LIVE</span></div></section>
<section class="visual"><div class="label"><span>AUTHORIZED CAPTURE / C1</span><span>SAMPLED EXIT · IN</span></div><figure><img src="data:image/png;base64,${image.toString("base64")}"><figcaption class="caption"><span>MONID RUN / 01MA9Z395GVFFH073RDBY6KAHV</span><span>$0.001</span></figcaption></figure></section>
</main></body></html>`, { waitUntil: "load" });
await page.evaluate(() => document.fonts.ready);
await page.screenshot({ path: new URL("../docs/media/before-you-tap-banner.png", import.meta.url).pathname });
await browser.close();
console.log("Rendered docs/media/before-you-tap-banner.png");
