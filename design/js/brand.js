// Colour study only (colours.html). Ink, number 8, was picked and lives in css/tokens.css; do not ship this file.
// light/dark = the coloured head on that theme. mark = app mark + field badge + toolbar icon on [light, dark] surfaces.
const BRANDS=[
 {n:1,name:'Brass',hue:92,light:'#FDCF22',dark:'#F0C125',mark:['#FDCF22','#F0C125'],text:'dark'},
 {n:2,name:'Vermilion',hue:32,lch:[[.56,.21],[.56,.21],[.62,.21]]},
 {n:3,name:'Raspberry',hue:2,lch:[[.5,.2],[.53,.205],[.625,.21]]},
 {n:4,name:'Violet',hue:298,lch:[[.45,.2],[.52,.2],[.62,.18]]},
 {n:5,name:'Petrol',hue:225,lch:[[.4,.074],[.52,.095],[.61,.11]]},
 {n:6,name:'Emerald',hue:164,lch:[[.49,.107],[.535,.117],[.61,.133]]},
 {n:7,name:'Olive',hue:108,lch:[[.46,.094],[.545,.111],[.62,.126]]},
 {n:8,name:'Ink',hue:100,light:'#1E1D19',dark:'#ECEBE7',mark:['#1E1D19','#ECEBE7'],text:'swap'}];
(()=>{const hex=([L,C],h)=>{const r=h*Math.PI/180,f=c=>{const a=c*Math.cos(r),b=c*Math.sin(r),l=(L+.3963377774*a+.2158037573*b)**3,m=(L-.1055613458*a-.0638541728*b)**3,s=(L-.0894841775*a-1.291485548*b)**3;return[4.0767416621*l-3.3077115913*m+.2309699292*s,-1.2684380046*l+2.6097574011*m-.3413193965*s,-.0041960863*l-.7034186147*m+1.707614701*s]};
  while(f(C).some(v=>v<0||v>1))C-=.0005;return'#'+f(C).map(v=>Math.round(255*(v<=.0031308?12.92*v:1.055*v**(1/2.4)-.055)).toString(16).padStart(2,'0')).join('').toUpperCase()};
 let css='';for(const b of BRANDS){if(b.lch){b.light=hex(b.lch[0],b.hue);b.dark=hex(b.lch[1],b.hue);b.mark=[b.light,hex(b.lch[2],b.hue)]}
  if(b.n==8)continue;for(const[t,p,m]of[['light',b.light,b.mark[0]],['dark',b.dark,b.mark[1]]]){const pale=b.text=='dark',ink=pale?'#241B00':'#FFFFFF';
   css+=`[data-brand="${b.n}"][data-theme=${t}] .hue.own{--h:${b.hue};--plate:${p};--plate-ink:${ink};--plate-ink-2:${pale?'#43340A':'#FFFFFF'};--on-plate-ink:${pale?'#FFFFFF':`oklch(.27 .055 ${b.hue})`};--tile:${m};--tile-ink:${ink};--inv:${ink};--inv-dot:${p}}`;
   // white text: wells darken instead of lighten, so text in them stays readable
   if(!pale)css+=`[data-brand="${b.n}"][data-theme=${t}] .plate.own :is(.search,.btn.tint){background:rgb(0 0 0/.17)}[data-brand="${b.n}"][data-theme=${t}] .plate.own .btn.tint:hover{background:rgb(0 0 0/.27)}`}
  css+=`html[data-brand="${b.n}"]{--brand-line:${b.mark[1]}}`}
 document.head.append(Object.assign(document.createElement('style'),{textContent:css}))})();
const BRAND=Math.min(8,Math.max(1,+new URLSearchParams(location.search).get('brand')||8));
document.documentElement.dataset.brand=BRAND;
