// Page visit for the browser_exec oracle. Run as: node <this file> <input.json> <output.json>
//
// The input names one navigation and a function name. The script loads the
// page in headless Chromium, exposes a function of that name to every frame,
// and writes down which frames called it. It decides nothing: the verdict is
// made by the server from what is written here.
//
// Every request of the browser goes through the proxy named in the input. That
// proxy belongs to the server and lets only the target's host through, so
// nothing in this file is relied on to keep the visit in scope.
'use strict';

const fs = require('fs');

const [inputPath, outputPath] = process.argv.slice(2);

function finish(result) {
  fs.writeFileSync(outputPath, JSON.stringify(result));
}

function fail(code, err) {
  finish({ error: code, detail: String((err && err.message) || err || '').slice(0, 600) });
}

async function launch(playwright, input) {
  const options = {
    headless: true,
    proxy: { server: input.proxy, bypass: '<-loopback>' },
    args: ['--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu', '--no-first-run', '--disable-background-networking'],
  };
  const candidates = [undefined, ...input.executables.filter((p) => fs.existsSync(p))];
  let last;
  for (const executablePath of candidates) {
    try {
      return await playwright.chromium.launch(executablePath ? { ...options, executablePath } : options);
    } catch (err) {
      last = err;
    }
  }
  throw last;
}

async function main() {
  const input = JSON.parse(fs.readFileSync(inputPath, 'utf8'));
  let playwright;
  try {
    playwright = require('playwright');
  } catch (err) {
    try {
      playwright = require('playwright-core');
    } catch (err2) {
      return fail('playwright_missing', err);
    }
  }
  let browser;
  try {
    browser = await launch(playwright, input);
  } catch (err) {
    return fail('browser_missing', err);
  }
  try {
    const context = await browser.newContext({
      ignoreHTTPSErrors: true,
      serviceWorkers: 'block',
      acceptDownloads: false,
      extraHTTPHeaders: input.context_headers,
    });
    if (input.cookies.length) {
      await context.addCookies(input.cookies.map((c) => ({ name: c.name, value: c.value, url: input.origin + '/' })));
    }
    const calls = [];
    await context.exposeBinding(input.function, (source) => {
      if (calls.length < 16) {
        calls.push({ frame_url: String(source.frame.url()).slice(0, 2000) });
      }
    });
    const page = await context.newPage();
    page.on('dialog', (dialog) => dialog.dismiss().catch(() => {}));

    // The first request of the main frame is the recorded request: its
    // method, headers and body. Everything after it is the browser's own.
    let first = true;
    await page.route('**/*', async (route) => {
      const request = route.request();
      if (first && request.isNavigationRequest() && request.frame() === page.mainFrame()) {
        first = false;
        const override = { method: input.method, headers: { ...request.headers(), ...input.headers } };
        if (input.body_b64) {
          override.postData = Buffer.from(input.body_b64, 'base64');
        }
        return route.continue(override);
      }
      return route.continue();
    });

    let status = 0;
    let headers = {};
    let body = Buffer.alloc(0);
    let navError = '';
    try {
      const response = await page.goto(input.url, { waitUntil: 'load', timeout: input.nav_timeout_ms });
      if (response) {
        status = response.status();
        headers = response.headers();
        try {
          body = await response.body();
        } catch (err) {
          // A redirect or an empty answer has no body to read.
        }
      }
    } catch (err) {
      navError = String(err.message || err).slice(0, 600);
    }

    // Scripts that run on load have run by now; give timers and late inserts
    // a moment, and stop as soon as the function was called.
    const deadline = Date.now() + input.settle_ms;
    while (calls.length === 0 && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 100));
    }

    finish({
      calls,
      status,
      headers,
      body_b64: body.subarray(0, input.body_cap).toString('base64'),
      final_url: String(page.url()).slice(0, 2000),
      nav_error: navError,
    });
  } catch (err) {
    fail('harness_error', err);
  } finally {
    await browser.close().catch(() => {});
  }
}

main().catch((err) => fail('harness_error', err));
