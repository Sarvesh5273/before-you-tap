import {chromium} from '../app/node_modules/playwright/index.mjs'
import fs from 'node:fs'
const browser=await chromium.launch({args:["--disable-blink-features=WebShare"],executablePath:'/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'})
const ctx=await browser.newContext({viewport:{width:1440,height:900},permissions:['clipboard-read','clipboard-write'],recordVideo:{dir:'/private/tmp/bytake',size:{width:1440,height:900}}})
const start=Date.now(), p=await ctx.newPage(),wait=t=>p.waitForTimeout(t), marks=[]
const stamp=(t,...info)=>{marks.push([t,(Date.now()-start)/1000,...info]);console.log(marks.at(-1))}
const btn=name=>p.getByRole('button',{name}).first(),loc=s=>p.locator(s).first()
let x=1230,y=440
async function point(el,t,click=false,fx=.5,fy=.5,ms=650){
 await el.waitFor({state:'visible',timeout:12000})
 const b=await el.boundingBox(),X=b.x+b.width*fx,Y=b.y+b.height*fy
 if(Y<0||Y>899) throw Error('offscreen '+el+' '+Y)
 const begin=Date.now()
 for(;;){let u=Math.min(1,(Date.now()-begin)/ms),v=u*u*(3-2*u)
 await p.mouse.move(x+(X-x)*v,y+(Y-y)*v-25*Math.sin(Math.PI*v))
 if(u===1)break;await wait(13)}
 x=X;y=Y;await wait(130);stamp(t,x,y)
 if(click){await p.mouse.click(x,y,{delay:85});await wait(270)}
}
async function scroll(el,top=110){
 await el.evaluate((e,top)=>window.scrollBy({top:e.getBoundingClientRect().top-top,behavior:'smooth'}),top);await wait(1050)
}
async function run(url,second){
 await p.evaluate(u=>navigator.clipboard.writeText(u),url)
 await point(btn('Paste'),second?36.6:7.5,true)
 await wait(second?200:950)
 await point(btn('Inspect URL'),second?37.7:10.6,true)
 await p.waitForFunction(()=>document.querySelector('.composition-origin--generated,.composition-warning')&&!document.querySelector('.composition-progress'),null,{timeout:80000})
 for(let tries=0;tries<2&&await loc('.composition-warning').count();tries++){
  await btn('Retry OpenUI').click()
  await wait(600)
  await p.waitForFunction(()=>document.querySelector('.composition-origin--generated,.composition-warning')&&!document.querySelector('.composition-progress'),null,{timeout:80000})
 }
 if(await loc('.composition-warning').count())throw Error('generation failed')
 await loc('.capture-image').waitFor()
 await wait(380);stamp(second?41.5:14.6)
}
try{
 await p.goto('http://127.0.0.1:16173',{waitUntil:'networkidle'})
 await p.evaluate(()=>{
 const m=document.createElement('div')
 m.style='position:fixed;pointer-events:none;z-index:2147483647;left:1230px;top:440px'
 m.innerHTML='<svg width="34" height="43" viewBox="0 0 34 43" style="filter:drop-shadow(0 2px 2px #0006)"><path d="M2 2L29 24H17L24 37L16 41L10 27L2 35Z" fill="#141410" stroke="white" stroke-width="2.5" stroke-linejoin="round"/></svg>'
 document.body.append(m)
 addEventListener('mousemove',e=>{m.style.left=e.clientX+'px';m.style.top=e.clientY+'px'})
 addEventListener('mousedown',()=>{let r=document.createElement('div');r.style='position:absolute;left:-24px;top:-24px;width:48px;height:48px;border:5px solid #ff5120;border-radius:50%;background:#ff572b33';m.append(r);r.animate([{transform:'scale(.3)'},{transform:'scale(1.65)',opacity:0}],480).onfinish=()=>r.remove()})
 })
 console.log('Native share',await p.evaluate(()=>typeof navigator.share)); if(!process.env.SECOND_ONLY){stamp(0);await wait(900)
 await point(loc('#url-input'),3.6,true,.3,.5,1250);await wait(900)
 await run('http://www.telstra-mail-kyc-suite.weebly.com/',false)
 await scroll(loc('.capture-frame'),205)
 await point(loc('.capture-frame'),17,false,.35,.45)
 await point(loc('.field-counts'),20.4,false,.16,.57,900);await wait(600)
 await point(loc('.field-counts'),22,false,.49,.57);await wait(550)
 await point(btn('Enlarge screenshot'),24,true)
 await wait(750);await point(btn('Close'),25.8,true)
 await point(btn('Reporting options'),26.8,true);await wait(850)
 await point(btn('Close reporting options'),28.6,true)
 const record=loc('details.record-details summary')
 await scroll(record,250);await point(record,30,true)
 await scroll(record,170);await point(loc('details.record-details'),32.5,false,.4,.62)
 await wait(850)
 await scroll(btn('New inspection'),180)
 await point(btn('New inspection'),35.4,true)
 }
 await run('https://support-wallet-ledger-live-login-cd-five.vercel.app/ledger%20form/verify.html/',true)
 await scroll(loc('.evidence-gaps'),310)
 await point(loc('.evidence-gaps'),44.6,false,.38,.55);await wait(900)
 await point(btn('Share inspection brief'),48.6,true)
 await wait(550);const brief=await p.evaluate(()=>navigator.clipboard.readText())
 console.log(brief.length,brief.match(/Missing components:.*/)?.[0]);if(!brief.includes('Missing components: location')||!brief.includes('support-wallet-ledger'))throw Error('Missing clipboard proof')
 console.log('Verified clipboard, location missing')
 await wait(950);stamp(50)
 await p.evaluate(text=>{
  const aside=document.createElement('aside')
  aside.style='position:fixed;bottom:0;left:0;right:0;z-index:900;background:#171711;color:#f7f4eb;padding:36px 62px 48px;border-top:6px solid #ff6038;font:26px/1.65 monospace'
  const title=document.createElement('div')
  title.style='font:bold 18px monospace;letter-spacing:2px;color:#ff805a;margin-bottom:24px'
  title.textContent='DEMO  /  COPIED BRIEF  ·  CLIPBOARD EXCERPT'
  aside.append(title)
  for(const line of text.split('\n').filter(s=>/^(Status:|Location:|Missing components:|Before You Tap)/.test(s))){
   const item=document.createElement('div');item.textContent=line
   if(line.startsWith('Missing'))item.style='color:#ff805a;font-weight:bold'
   aside.append(item)
  }
  document.body.append(aside)
  aside.animate([{transform:'translateY(100%)'},{transform:'translateY(0)'}],{duration:450,easing:'ease-out'})
 },brief)
 await wait(1050);await point(p.locator('aside').last(),52,false,.52,.76)
 await wait(2700);stamp(56)
} catch(e){console.log(e.message);await p.screenshot({path:'/private/tmp/byerr.jpg'});process.exitCode=1}
finally{let video=p.video();await ctx.close();await video.saveAs('/private/tmp/byt-proof.webm');fs.writeFileSync('/private/tmp/prooftiming.json',JSON.stringify(marks));await browser.close()}
