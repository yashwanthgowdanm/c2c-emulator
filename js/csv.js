/* Reads CSV or tab-separated text into objects, using the header row (lower-cased). Also reads Zeek logs. */
(function(root){
"use strict";
function parse(text){
  text=String(text).replace(/^\ufeff/,"");
  const z=text.match(/^#fields\t(.+)$/m);
  if(z){const h=z[1].trim().split("\t");return text.split(/\r?\n/).filter(l=>l&&l[0]!=="#").map(l=>{const c=l.split("\t");return Object.fromEntries(h.map((k,i)=>[k.toLowerCase(),c[i]==null||c[i]==="-"?"":c[i]]));});}
  const first=text.split(/\r?\n/)[0]||"",d=["\t",";",","].sort((a,b)=>first.split(b).length-first.split(a).length)[0],rows=[];
  let row=[],f="",q=false;
  for(let i=0;i<text.length;i++){const c=text[i];
    if(q){if(c==='"'){if(text[i+1]==='"'){f+='"';i++;}else q=false;}else f+=c;}
    else if(c==='"')q=true;else if(c===d){row.push(f);f="";}
    else if(c==="\n"){row.push(f.replace(/\r$/,""));f="";if(row.some(x=>x.trim()))rows.push(row);row=[];}else f+=c;}
  row.push(f.replace(/\r$/,""));if(row.some(x=>x.trim()))rows.push(row);
  const h=(rows.shift()||[]).map(x=>x.trim().toLowerCase());
  return rows.map(r=>Object.fromEntries(h.map((k,i)=>[k,(r[i]||"").trim()])));
}
const pick=(o,names)=>{for(const n of names)if(o[n]!=null&&o[n]!=="")return o[n];return "";};
/* Seconds since 1970 from a Unix time (s or ms) or a date string. */
function seconds(v){if(v==="")return NaN;const n=Number(v);if(isFinite(n))return n>1e11?n/1000:n;const t=Date.parse(String(v).replace(/^(\d{4}-\d\d-\d\d) /,"$1T"));return t/1000;}
const cell=v=>{v=String(v==null?"":v);if(/^[=+\-@\t]/.test(v)&&!isFinite(v))v="'"+v;return /[",\n]/.test(v)?'"'+v.replace(/"/g,'""')+'"':v;};
const write=(head,rows)=>[head].concat(rows).map(r=>r.map(cell).join(",")).join("\n")+"\n";
const api={parse,pick,seconds,write};
if(typeof module!=="undefined"&&module.exports)module.exports=api;else root.CSV=api;
})(typeof window!=="undefined"?window:this);
