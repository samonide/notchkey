// Fake data only. Every person, address, password and code here is invented.
const ME='mira@holt.example';
const mk=(name,host,user,o={})=>({id:host+'/'+user,name,host,user,pw:'Tr7#kelp-Vane20',...o});
const CURRENT='github.com';
const LOGINS=[
 mk('GitHub','github.com',ME,{pw:'vK8$mossLantern-41',otp:1,recent:1,used:'Used today',changed:'14 March 2026',notes:'Recovery codes are in the blue folder.'}),
 mk('GitHub','github.com','holt-infra',{pw:'qZ!90rill.Cobalt',otp:1,used:'Used 3 weeks ago',changed:'2 June 2025'}),
 mk('Fastmail','fastmail.com',ME,{otp:1,recent:2}),
 mk('Hetzner','hetzner.com','K0419882',{otp:1,recent:3}),
 mk('Proxmox','pve.lab.holt.example','root@pam',{recent:4}),
 mk('Figma','figma.com',ME,{recent:5}),
 mk('Jellyfin','media.lab.holt.example','mira',{recent:6}),
 mk('Wise','wise.com',ME,{otp:1,recent:7}),
 ...`Adobe|adobe.com
Airbnb|airbnb.com
Arch Linux Wiki|wiki.archlinux.org
Backblaze|backblaze.com
Bandcamp|bandcamp.com
Booking|booking.com
Cloudflare|cloudflare.com
Codeberg|codeberg.org
Deezer|deezer.com
Discord|discord.com
Docker Hub|hub.docker.com
Dropbox|dropbox.com
eBay|ebay.com
Etsy|etsy.com
Flickr|flickr.com
Framer|framer.com
Gitea|git.lab.holt.example
Grafana|grafana.lab.holt.example
Grammarly|grammarly.com
Hacker News|news.ycombinator.com
Home Assistant|home.lab.holt.example
IKEA|ikea.com
Immich|photos.lab.holt.example
JetBrains|jetbrains.com
Kagi|kagi.com
Kickstarter|kickstarter.com
Last.fm|last.fm
Linear|linear.app
Mastodon|mastodon.social
Medium|medium.com
Miro|miro.com
Netlify|netlify.com
Nextcloud|cloud.lab.holt.example
Notion|notion.so
npm|npmjs.com
OpenStreetMap|openstreetmap.org
OPNsense|fw.lab.holt.example
Paperless|docs.lab.holt.example
Pinterest|pinterest.com
Porkbun|porkbun.com
Proton|proton.me
Raindrop|raindrop.io
Reddit|reddit.com
Sentry|sentry.io
Slack|slack.com
SoundCloud|soundcloud.com
Spotify|spotify.com
Steam|steampowered.com
Strava|strava.com
Stripe|stripe.com
Tailscale|tailscale.com
Todoist|todoist.com
Trello|trello.com
Uptime Kuma|status.lab.holt.example
Vercel|vercel.com
Vimeo|vimeo.com
Wikipedia|wikipedia.org
YNAB|ynab.com
Zoom|zoom.us`.split('\n').map((l,i)=>{const[n,h]=l.split('|');return mk(n,h,h.includes('holt.example')?'mira':ME,{otp:i%3==0?1:0})})];
const cardLine=c=>`ending ${c.num.slice(-4)}, expires ${c.exp}`;
// 0000 numbers: no real card can have them
const CARDS=[{id:'c1',kind:'card',name:'Everyday debit',host:'card-everyday-debit',num:'0000 0000 0000 4021',holder:'Mira Holt',exp:'08/28',cvc:'000',notes:'Shared with Jonas for groceries.',fav:1},{id:'c2',kind:'card',name:'Travel credit',host:'card-travel-credit',num:'0000 0000 0000 7718',holder:'Mira Holt',exp:'01/29',cvc:'000',notes:''}].map(c=>({...c,user:cardLine(c)}));
const NOTES=[{id:'n1',kind:'note',name:'Home router recovery',host:'note-home-router-recovery',fav:1,changed:'2 October 2026',text:`Admin page: 10.0.0.1
Hold reset for 10 seconds until the light blinks twice.

Recovery codes
KELP-0417-TERN
MOSS-2280-VANE
FERN-9063-COVE

After a reset, load the backup named "router-autumn" from the storage box.`},{id:'n2',kind:'note',name:'Storage box passphrase',host:'note-storage-box-passphrase',changed:'19 January 2026',text:'copper-lantern-meadow-otter-58'},{id:'n3',kind:'note',name:'Alarm company',host:'note-alarm-company',changed:'7 May 2025',text:'Customer number 000-000. They ask for the code word first: marmalade.'}].map(n=>({...n,user:'Secure note'}));
LOGINS.find(l=>l.name=='Proxmox').fav=1;LOGINS.find(l=>l.name=='Fastmail').fav=1;LOGINS[0].fav=1;
const LONG=[mk('Bundesministerium für Digitales und Staatsmodernisierung Serviceportal','anmeldung.serviceportal.verwaltung.digital-staatsmodernisierung.example','maria-magdalena.holt-vandenberghe+behoerden@langer-domainname.holt.example',{recent:1,otp:1,changed:'9 May 2024',pw:'correct-harbour-9-velvet-Tinsel-orbit-22-meadow-Quartz-lantern!'}),
 mk('Staging (do not use for production, ask infra first)','k8s-dashboard.staging.eu-central-1.internal.lab.holt.example','system:serviceaccount:kube-system:dashboard-admin-readonly',{recent:2})];
const MANY=Array.from({length:1180},(_,i)=>mk('Node '+String(i+1).padStart(4,'0'),`node-${String(i+1).padStart(4,'0')}.lab.holt.example`,'root'));
const otpOf=(id,w)=>{const n=String(hash(id+w)%1e6).padStart(6,'0');return n.slice(0,3)+' '+n.slice(3)};
const otpNow=id=>{const s=Date.now()/1000;return{code:otpOf(id,Math.floor(s/30)),left:30-Math.floor(s%30)}};
const esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const tint=p=>[...p].map(c=>/\d/.test(c)?`<b class="d">${c}</b>`:/[a-z]/i.test(c)?c:`<b class="s">${esc(c)}</b>`).join('');
const WORDS='amber anchor birch canyon cedar cobalt comet copper coral delta ember falcon fjord garnet harbour hazel indigo island juniper kelp lagoon lantern maple marble meadow mosaic nectar nickel orbit otter pebble pepper pine quartz raven ripple saffron sierra silver summit tide timber tulip umber velvet walnut willow winter zephyr'.split(' ');
const rnd=n=>{const m=Math.floor(4294967296/n)*n,a=new Uint32Array(1);do crypto.getRandomValues(a);while(a[0]>=m);return a[0]%n};
function makePw(g){if(g.kind=='words'){return Array.from({length:g.words},()=>{const w=WORDS[rnd(WORDS.length)];return g.caps?w[0].toUpperCase()+w.slice(1):w}).join('-')+(g.num?'-'+(10+rnd(90)):'')}
 const sets=['abcdefghijkmnopqrstuvwxyz'];if(g.caps)sets.push('ABCDEFGHJKLMNPQRSTUVWXYZ');if(g.num)sets.push('23456789');if(g.sym)sets.push('!#$%&*+-=?@_');
 const all=sets.join('');const o=sets.map(s=>s[rnd(s.length)]);while(o.length<g.len)o.push(all[rnd(all.length)]);for(let i=o.length-1;i>0;i--){const j=rnd(i+1);[o[i],o[j]]=[o[j],o[i]]}return o.join('')}
