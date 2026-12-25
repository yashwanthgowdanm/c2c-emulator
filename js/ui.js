/* Small page helpers shared by the three security demos. */
(function(){
"use strict";
const U=window.U={};
U.$=s=>document.querySelector(s);
U.esc=s=>String(s==null?"":s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
U.download=(name,text,type)=>{const a=document.createElement("a");a.href=URL.createObjectURL(new Blob([text],{type}));a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);};
/* Any element with data-tip shows it on hover, focus or tap. */
const tip=document.createElement("div");tip.id="tip";tip.hidden=true;document.body.appendChild(tip);
const show=(el,x,y)=>{tip.textContent=el.dataset.tip;tip.hidden=false;const w=tip.offsetWidth,h=tip.offsetHeight;tip.style.left=Math.max(6,Math.min(innerWidth-w-6,x+12))+"px";tip.style.top=(y-h-12<4?y+16:y-h-12)+"px";};
document.addEventListener("pointermove",e=>{const el=e.target.closest&&e.target.closest("[data-tip]");if(el)show(el,e.clientX,e.clientY);else tip.hidden=true;});
document.addEventListener("pointerdown",e=>{const el=e.target.closest("[data-tip]");if(el)show(el,e.clientX,e.clientY);});
document.addEventListener("scroll",()=>{tip.hidden=true;},true);
if("serviceWorker" in navigator&&location.protocol==="https:")navigator.serviceWorker.register("sw.js").catch(()=>{});
})();
