// "Every site gets its own cut key": domain -> colour + bitting (the depth of each cut). Pure and deterministic.
// Only ever fed the domain, never the password, so the shape gives nothing away.
const COLOURS=[[38,.15,.76],[58,.15,.8],[132,.115,.84],[148,.145,.77],[183,.105,.8],[225,.105,.79],[258,.125,.735],[350,.115,.815],[300,.105,.77],[78,.055,.83]];
function hash(s){let h=2166136261;for(const c of s){h^=c.codePointAt(0);h=Math.imul(h,16777619)}h^=h>>>15;h=Math.imul(h,2246822519);h^=h>>>13;return h>>>0}
const hs=d=>{const c=COLOURS[hash('v7522'+d)%COLOURS.length];return`--h:${c[0]};--c:${c[1]};--l:${c[2]}`};
// n cuts, each 1..3 deep, never all the same
function cuts(d,n){let x=hash('cut'+d)||1;const o=[];for(let i=0;i<n;i++){x^=x<<13;x>>>=0;x^=x>>>17;x^=x<<5;x>>>=0;o.push(1+(x>>>4)%3)}if(new Set(o).size==1)o[0]=o[0]%3+1;return o}
const OWN=[2,3,1,3,2,1,2,3,1,1,3,2,1,3];
// Tile: cuts run down the right side, like a key held blade-up. V notches, 1 unit = 2px, small flat at the bottom.
function tile(d,letter,o={}){const s=o.size||32,ds=o.blank?[]:o.own?[3,1,2]:cuts(d,3);
  let p='M8 0H26Q32 0 32 6';ds.forEach((k,i)=>{const y=8+i*8,x=k*1.75;p+=`V${(y-x*.55-.8).toFixed(2)}L${(32-x).toFixed(2)} ${(y-.8).toFixed(2)}V${(y+.8).toFixed(2)}L32 ${(y+x*.55+.8).toFixed(2)}`});
  p+='V26Q32 32 26 32H8Q0 32 0 24V8Q0 0 8 0Z';
  return `<svg class="tile hue ${o.own?'own':''} ${o.blank?'blank':''}" style="${o.own||o.blank?'':hs(d)}" width="${s}" height="${s}" viewBox="0 0 32 32" aria-hidden="true"><path d="${p}"/>${o.own?'<circle cx="12.5" cy="16" r="5"/>':o.glyph?`<g class="gl" transform="translate(3.9 6.4) scale(.8)">${ICONS[o.glyph]}</g>`:`<text x="13.4" y="22">${letter}</text>`}</svg>`}
// Plate edge: the same key, full width. Straight blade, cuts at an even pitch.
// Blank with a known domain: dotted lines show the cuts still to be made, so "unsaved" never relies on grey alone.
function plateEdge(d,w=400,o={}){const pitch=33,n=Math.floor((w-24)/pitch),src=o.own?OWN:cuts(d||'',14),ds=Array.from({length:n},(_,i)=>src[i%14]),H=16,x0=(w-n*pitch)/2+pitch/2;
  let p=`M0 0H${w}V${H}`,dash='';for(let i=ds.length-1;i>=0;i--){const c=x0+i*pitch,k=ds[i]*4.6,f=4,s=k*.62;const v=`L${(c+f).toFixed(2)} ${(H-k).toFixed(2)}H${(c-f).toFixed(2)}L${(c-f-s).toFixed(2)} ${H}`;if(o.blank)dash+=`M${(c+f+s).toFixed(2)} ${H}`+v;else p+=`H${(c+f+s).toFixed(2)}`+v}
  return `<svg class="cutsvg" width="${w}" height="${H}" viewBox="0 0 ${w} ${H}" aria-hidden="true"><path fill="currentColor" d="${p}H0Z"/>${dash&&d?`<path class="tocut" d="${dash}"/>`:''}</svg>`}
