// positiveLife4me: lets the site install like an app and open without a connection
const CACHE="pl4m-v10";
const CORE=["./","index.html","manifest.webmanifest","icon-192.png","icon-512.png","icon-maskable-512.png","apple-touch-icon.png"];
self.addEventListener("install",e=>{e.waitUntil(caches.open(CACHE).then(c=>c.addAll(CORE).then(()=>c.add("flare-forecast").catch(()=>{}))));self.skipWaiting()});
self.addEventListener("activate",e=>{e.waitUntil(caches.keys().then(ks=>Promise.all(ks.filter(k=>k!==CACHE&&k!=="pl4m-share").map(k=>caches.delete(k)))).then(()=>self.clients.claim()))});
self.addEventListener("fetch",e=>{
  const r=e.request;
  // a run shared from another app (the phone's Share menu): keep its picture here on the phone, then open the Activity page to read it
  if(r.method==="POST"&&new URL(r.url).pathname==="/share-run"){e.respondWith((async()=>{const q=new URLSearchParams({share:"1"});
    try{const f=await r.formData();[["title","st"],["text","sx"],["url","su"]].forEach(([k,n])=>{const v=f.get(k);if(typeof v==="string"&&v)q.set(n,v.slice(0,2000))});
      const m=f.getAll("media").find(x=>x&&typeof x!=="string"&&x.size);if(m){const c=await caches.open("pl4m-share");await c.put("/shared-image",new Response(m,{headers:{"content-type":m.type||"image/jpeg"}}));q.set("img","1")}}catch(err){}
    return Response.redirect(new URL("/?"+q.toString()+"#activity",self.location.origin).href,303)})());return}
  if(r.method!=="GET")return;
  // never cache the private profile and workout helpers
  if(new URL(r.url).pathname.startsWith("/api/"))return;
  // meditation voice clips stream straight from the site (the browser asks for them in pieces)
  if(new URL(r.url).pathname.startsWith("/gm-audio/"))return;
  // outside services (weather, place search, fonts) go straight to the network, never saved or replaced
  if(new URL(r.url).origin!==self.location.origin)return;
  // /track/lifting style links open the matching page inside the app (#track/lifting), online or offline
  if(r.mode==="navigate"&&/^\/track(\/|$)/.test(new URL(r.url).pathname)){const u=new URL(r.url);e.respondWith(Response.redirect(u.origin+"/#"+u.pathname.slice(1).replace(/\/+$/,""),302));return}
  // Pages: try the network first so updates show right away, fall back to the saved copy offline
  if(r.mode==="navigate"){const pth=new URL(r.url).pathname,isMain=["/","/index.html"].includes(pth),isFlare=["/flare-forecast","/flare-forecast.html"].includes(pth);
    e.respondWith(fetch(r).then(res=>{if((isMain||isFlare)&&res.ok&&!res.redirected){const cp=res.clone();caches.open(CACHE).then(c=>c.put(isMain?"index.html":"flare-forecast",cp))}return res}).catch(()=>caches.match(isMain?"index.html":isFlare?"flare-forecast":r).then(m=>m||caches.match("index.html"))));return}
  // Everything else (images, logos, icons): get the current file from the site so changes show right away,
  // keep a copy for offline, and use the saved copy only when there's no connection
  e.respondWith(fetch(r).then(res=>{if(res&&res.ok){const cp=res.clone();caches.open(CACHE).then(c=>c.put(r,cp))}return res}).catch(()=>caches.match(r)));
});
