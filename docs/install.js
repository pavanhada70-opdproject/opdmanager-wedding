/* Install-as-app helper, shared by the family app and the event manager diary. */
(function(){
 if("serviceWorker" in navigator)navigator.serviceWorker.register("/sw.js").catch(function(){});
 var dp=null,ua=navigator.userAgent,ios=/iphone|ipad|ipod/i.test(ua)||(/macintosh/i.test(ua)&&navigator.maxTouchPoints>1);
 var sa=function(){return matchMedia("(display-mode: standalone)").matches||navigator.standalone===true};
 var en=function(){return document.documentElement.lang==="en"};
 var tx={t:["📲 इसे ऐप की तरह इंस्टॉल करें","📲 Install as an app"],s:["होम स्क्रीन पर आइकन, एक टैप में खुलेगा","Icon on your home screen, opens in one tap"],go:["इंस्टॉल","Install"],no:["बाद में","Later"],
  ios:["iPhone पर: नीचे Safari में शेयर बटन (⬆️) दबाएं, फिर “Add to Home Screen / होम स्क्रीन में जोड़ें” चुनें, फिर Add दबाएं।","On iPhone: in Safari tap the Share button (⬆️), choose “Add to Home Screen”, then tap Add."],
  other:["ब्राउज़र के मेनू (⋮) में “Install app” या “Add to Home screen” चुनें।","Open the browser menu (⋮) and choose “Install app” or “Add to Home screen”."],done:["✅ ऐप इंस्टॉल हो गया","✅ App installed"]};
 var T=function(k){return tx[k][en()?1:0]};
 var css=document.createElement("style");css.textContent="#instBar{position:fixed;left:50%;transform:translateX(-50%);top:10px;z-index:9999;width:min(94vw,460px);background:#fff;border:1px solid #eadde2;border-radius:18px;box-shadow:0 10px 30px rgba(80,0,30,.18);padding:12px 14px;display:flex;gap:10px;align-items:center;font:inherit}#instBar img{width:44px;height:44px;border-radius:12px}#instBar b{display:block}#instBar small{color:#6b5560}#instBar button{border:0;border-radius:12px;padding:10px 14px;font:inherit;font-weight:700;cursor:pointer}#instGo{background:#b0124a;color:#fff}#instNo{background:#f4e9ed;color:#5a2236}#instHelp{position:fixed;inset:auto 0 0 0;z-index:10000;background:#fff;border-radius:20px 20px 0 0;box-shadow:0 -10px 30px rgba(0,0,0,.2);padding:18px 18px 28px;font-size:17px;line-height:1.5}";
 document.head.appendChild(css);
 var icon=location.pathname.indexOf("/vendor")===0?"/icons/v192.png":"/icons/w192.png";
 function help(){var h=document.getElementById("instHelp");if(h)h.remove();h=document.createElement("div");h.id="instHelp";h.innerHTML="<b>"+T("t")+"</b><p>"+T(ios?"ios":"other")+"</p><button style='border:0;border-radius:12px;padding:10px 16px;background:#b0124a;color:#fff;font:inherit;font-weight:700'>OK</button>";h.querySelector("button").onclick=function(){h.remove()};document.body.appendChild(h)}
 function install(){if(sa())return;if(dp){dp.prompt();dp.userChoice.then(function(c){if(c.outcome==="accepted")hide();dp=null})}else help()}
 function hide(){var b=document.getElementById("instBar");if(b)b.remove()}
 function bar(){if(sa()||document.getElementById("instBar"))return;var last=+localStorage.getItem("wm_inst_no")||0;if(Date.now()-last<3*864e5)return;
  var b=document.createElement("div");b.id="instBar";b.innerHTML="<img src='"+icon+"' alt=''><div style='flex:1'><b>"+T("t")+"</b><small>"+T("s")+"</small></div><button id='instGo'>"+T("go")+"</button><button id='instNo' aria-label='later'>✕</button>";
  document.body.appendChild(b);b.querySelector("#instGo").onclick=install;b.querySelector("#instNo").onclick=function(){localStorage.setItem("wm_inst_no",Date.now());hide()}}
 addEventListener("beforeinstallprompt",function(e){e.preventDefault();dp=e;setTimeout(bar,4000)});
 addEventListener("appinstalled",function(){hide();dp=null});
 if(ios&&!sa())setTimeout(bar,6000);
 window.wmInstall=install;window.wmCanInstall=function(){return !sa()};
})();
