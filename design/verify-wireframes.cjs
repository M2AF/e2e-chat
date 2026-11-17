const fs = require('node:fs');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { createRequire } = require('node:module');
const playwrightPath = process.env.PLAYWRIGHT_CORE_PATH;
if (!playwrightPath) throw new Error('Set PLAYWRIGHT_CORE_PATH to an existing playwright-core installation. No install is performed.');
const { chromium } = createRequire(path.join(path.resolve(playwrightPath), 'package.json'))('./');
const assert = (condition, message) => { if (!condition) throw new Error(message); };
const luminance = hex => {
  const channels = hex.match(/[a-f0-9]{2}/gi).map(channel => parseInt(channel,16)/255).map(value => value <= 0.04045 ? value/12.92 : ((value+0.055)/1.055)**2.4);
  return channels[0]*0.2126 + channels[1]*0.7152 + channels[2]*0.0722;
};
const contrast = (first,second) => {
  const values = [luminance(first),luminance(second)].sort((left,right)=>right-left);
  return (values[0]+0.05)/(values[1]+0.05);
};
const tokenText = fs.readFileSync(path.join(__dirname,'tokens.css'),'utf8');
const contrastResults = [];
for (const [index,block] of [...tokenText.matchAll(/(?:^:root|\[data-theme="dark"\]) \{([\s\S]*?)\n\}/g)].entries()) {
  const values = Object.fromEntries([...block[1].matchAll(/--color-([\w-]+): (#[a-f0-9]{6});/g)].map(match=>[match[1],match[2]]));
  if (!values.text) continue;
  const pairs = [['text','bg'],['text','surface'],['text','subtle'],['text','outgoing'],['muted','surface'],['muted','bg'],['muted','selected'],['accent','surface'],['on-accent','accent'],['success','success-bg'],['warning','warning-bg'],['danger','danger-bg'],['danger','surface']];
  for (const [foreground,background] of pairs) {
    const ratio = contrast(values[foreground],values[background]);
    assert(ratio >= 4.5, `${index ? 'dark':'light'} ${foreground}/${background}: contrast ${ratio}`);
    contrastResults.push({theme:index ? 'dark':'light',foreground,background,ratio});
  }
  for (const foreground of ['border','focus']) {
    for (const background of ['surface','bg','subtle']) {
      const ratio = contrast(values[foreground],values[background]);
      assert(ratio >= 3, `${foreground}/${background}: contrast ${ratio}`);
      contrastResults.push({theme:index ? 'dark':'light',foreground,background,ratio});
    }
  }
}
async function run() {
  const browser = await chromium.launch({ headless: true });
  const screenshots = path.join(__dirname, 'screenshots');
  fs.mkdirSync(screenshots, { recursive:true });
  const results = [];
  try {
    for (const file of fs.readdirSync(path.join(__dirname, 'wireframes')).filter(name => name.endsWith('.html'))) {
      for (const theme of ['light', 'dark']) {
        for (const width of [1280, 900]) {
          const page = await browser.newPage({ viewport:{width, height:1000}, colorScheme:theme });
          const errors = [];
          const requests = [];
          page.on('pageerror', error => errors.push(error.message));
          page.on('console', message => { if (message.type() === 'error') errors.push(message.text()); });
          page.on('request', request => { if (!request.url().startsWith('file:')) requests.push(request.url()); });
          await page.goto(pathToFileURL(path.join(__dirname, 'wireframes', file)).href);
          await page.locator('h1').waitFor({state:'visible'});
          const metrics = await page.evaluate(() => ({
            width:document.documentElement.scrollWidth,
            viewport:innerWidth,
            background:getComputedStyle(document.body).backgroundColor,
            sidebar:document.querySelector('aside') ? getComputedStyle(document.querySelector('aside')).display : null,
            back:document.querySelector('.back') ? getComputedStyle(document.querySelector('.back')).display : null,
            badLinks:[...document.querySelectorAll('a')].map(link=>link.getAttribute('href')).filter(href=>!href.endsWith('.html'))
          }));
          const label = `${file.replace('.html','')}-${theme}-${width}`;
          assert(metrics.width === metrics.viewport, `${label}: horizontal overflow`);
          assert(metrics.background === (theme === 'dark' ? 'rgb(12, 23, 30)' : 'rgb(238, 243, 245)'), `${label}: wrong theme`);
          assert(errors.length === 0 && requests.length === 0, `${label}: browser errors or external requests`);
          assert(metrics.badLinks.length === 0, `${label}: unexpected link`);
          for (const href of await page.locator('a').evaluateAll(links=>links.map(link=>link.getAttribute('href')))) {
            assert(fs.existsSync(path.join(__dirname, 'wireframes', href)), `${label}: missing link ${href}`);
          }
          if (width === 900 && metrics.sidebar !== null && file !== 'chat-list.html') {
            assert(metrics.sidebar === 'none' && metrics.back !== 'none', `${label}: sidebar not collapsed`);
          }
          if (file === 'key-change.html') {
            assert(await page.getByRole('alert').isVisible(), `${label}: warning hidden`);
            assert(await page.getByRole('button', {name:'Send unavailable'}).isDisabled(), `${label}: send not blocked`);
            await page.keyboard.press('Escape');
            assert(await page.getByRole('alert').isVisible(), `${label}: Escape dismissed warning`);
            assert(await page.getByRole('link', {name:'Review safety number'}).getAttribute('href') === 'safety-number-jordan.html', `${label}: wrong identity target`);
          }
          await page.keyboard.press('Tab');
          assert(await page.evaluate(()=>document.activeElement.matches('a,button,input,textarea')), `${label}: keyboard focus unavailable`);
          await page.screenshot({path:path.join(screenshots, `${label}.png`), fullPage:true});
          results.push({label, ...metrics, errors, externalRequests:requests});
          await page.close();
        }
      }
    }
    fs.writeFileSync(path.join(__dirname,'browser-results.json'), JSON.stringify({generatedAt:new Date().toISOString(), contrastResults, results},null,2));
    console.log(`PASS: ${results.length} screen/theme/width combinations; screenshots captured.`);
  } finally { await browser.close(); }
}
run().catch(error=>{console.error(error);process.exitCode=1;});
