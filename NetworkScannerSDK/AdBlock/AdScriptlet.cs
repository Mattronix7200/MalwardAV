using System.Text;

namespace Malward.NetworkScanner.AdBlock;

public static class AdScriptlet
{

    private const string Library ="""
(function(){
  if(window.__abScr) return; window.__abScr=1; var W=window;
  var ME=document.currentScript, SOURCE='__MW_SOURCE__', NOVALUE={}, on=EventTarget.prototype.addEventListener;
  function noop(){}
  function runAt(when,fn){
    var steps={loading:1,asap:1,interactive:2,end:2,'2':2,complete:3,idle:3,'3':3}, want=steps[String(when||'')]||1;
    function now(){ return steps[document.readyState]||1; }
    if(now()>=want){ fn(); return; }
    var done=false;
    on.call(document,'readystatechange',function(){ if(done||now()<want) return; done=true; fn(); },true);
  }
  function named(args,key,from){
    for(var i=from||0;i<args.length-1;i++) if(String(args[i]).toLowerCase()===key.toLowerCase()) return args[i+1];
    return undefined;
  }
  function needleOf(s){
    var raw=String(s==null?'':s), not=raw.length>1&&raw.charAt(0)==='!';
    if(not) raw=raw.slice(1);
    var any=raw===''||raw==='*', re=toRe(raw);
    return { any:any&&!not, test:function(v){ return (any||re.test(String(v)))!==not; } };
  }
  function delayOf(s){
    var raw=String(s==null?'':s).trim(), not=raw.charAt(0)==='!';
    if(not) raw=raw.slice(1);
    var m=/^(\d*)-(\d*)$/.exec(raw), lo=parseInt(raw,10), hi=lo;
    if(m){ lo=m[1]===''?-Infinity:+m[1]; hi=m[2]===''?Infinity:+m[2]; }
    if(isNaN(lo)||isNaN(hi)) return { any:true, test:function(){ return true; } };
    return { any:false, test:function(v){ var n=Number(v); if(!isFinite(n)) n=0; return (n>=lo&&n<=hi)!==not; } };
  }
  function textOf(f){ try{ return typeof f==='function'?Function.prototype.toString.call(f):String(f); }catch(e){ return ''; } }
  function eachOwner(chain,fn){
    var parts=String(chain).split('.');
    (function ins(owner,i){
      if(owner==null) return;
      if(i===parts.length-1){ try{ fn(owner,parts[i]); }catch(e){} return; }
      var cur; try{ cur=owner[parts[i]]; }catch(e){ return; }
      if(cur&&(typeof cur==='object'||typeof cur==='function')){ ins(cur,i+1); return; }
      var rec=chainRec(owner,parts[i]); if(rec.broken) return;
      rec.kids.push(function(o){ ins(o,i+1); });
    })(W,0);
  }
  function accessorOf(owner,p){
    for(var o=owner;o;o=Object.getPrototypeOf(o)){
      var d=Object.getOwnPropertyDescriptor(o,p);
      if(d) return d.get?d:null;
    }
    return null;
  }
  function guardProperty(owner,p,check,onWrite){
    var native=accessorOf(owner,p), value=native?undefined:owner[p];
    Object.defineProperty(owner,p,{configurable:true,
      get:function(){ check(p); return native?native.get.call(this===undefined?owner:this):value; },
      set:function(v){ if(onWrite) check(p); if(native){ if(native.set) native.set.call(this===undefined?owner:this,v); } else value=v; }});
  }
  function hook(path,fn){
    eachOwner(path,function(o,p){
      var native=o[p]; if(typeof native!=='function') return;
      function run(t,th,a,target){
        var call={ self:th, args:a }, out;
        try{ out=fn(call); }catch(e){ out=undefined; }
        if(out&&out.error) throw out.error;
        if(out) return out.result;
        return target?Reflect.construct(t,call.args,target):Reflect.apply(t,rcv(call.self),call.args);
      }
      o[p]=new Proxy(native,{ apply:function(t,th,a){ return run(t,th,a); },
                              construct:function(t,a,target){ return run(t,undefined,a,target); } });
    });
  }
  function stackText(){
    var page=location.href.split('#')[0], out=[], lines=String(new Error().stack||'').split(/[\n\r]+/);
    for(var i=0;i<lines.length;i++){
      var line=lines[i].trim(); if(line.indexOf(SOURCE)>=0) continue;
      var m=/(.*?@)?(\S+)(:\d+):\d+\)?$/.exec(line); if(!m) continue;
      var url=m[2]; if(url.charAt(0)==='(') url=url.slice(1);
      if(url===page) url='inlineScript'; else if(url.indexOf('<anonymous>')===0) url='injectedScript';
      var fn=m[1]!==undefined?m[1].slice(0,-1):line.slice(0,m.index).trim();
      if(fn.indexOf('at')===0) fn=fn.slice(2).trim();
      out.push(' '+(fn+' '+url+m[3]+':1').trim());
    }
    return 'stackDepth:'+out.length+'\t'+out.join('\t');
  }
  function stackMatch(s){ var n=needleOf(s); return n.any?null:function(){ return n.test(stackText()); }; }
  W.__abStyle = W.__abStyle || (function(){
    function rnd(){
      var a=parseInt('a000000000',36), b=parseInt('zzzzzzzzzz',36);
      return 'd'+Math.floor(Math.random()*(b-a)+a).toString(36);
    }
    var globalAttr=rnd(), rules={}, sheet=null, fallback=null, ready=false;
    function ensure(){
      if(ready) return;
      ready=true;
      try{
        if(W.CSSStyleSheet && 'adoptedStyleSheets' in document){
          sheet=new W.CSSStyleSheet();
          document.adoptedStyleSheets=document.adoptedStyleSheets.concat([sheet]);
          return;
        }
      }catch(e){ sheet=null; }
      try{
        fallback=document.createElement('style');
        (document.head||document.documentElement).appendChild(fallback);
      }catch(e){ fallback=null; }
    }
    function addRule(css){
      ensure();
      try{
        if(sheet){ sheet.insertRule(css, sheet.cssRules.length); return true; }
        if(fallback){ fallback.appendChild(document.createTextNode(css)); return true; }
      }catch(e){}
      return false;
    }
    function attrFor(decl){
      var a=rules[decl];
      if(a) return a;
      a=rnd();
      if(!addRule('['+globalAttr+']['+a+']{'+decl+'}')) return null;
      rules[decl]=a;
      return a;
    }
    var statics={};
    function hideOne(sel){
      if(!sel) return false;
      if(statics[sel]) return statics[sel]===1;
      statics[sel] = addRule(sel+'{display:none!important}') ? 1 : 2;
      return statics[sel]===1;
    }
    return {
      hide:function(sel){
        var list = (typeof sel==='string') ? [sel] : (sel||[]);
        if(!list.length) return false;
        if(list.length>1 && hideOne(list.join(','))) return true;
        var any=false;
        for(var i=0;i<list.length;i++) if(hideOne(list[i])) any=true;
        return any;
      },
      marked:function(el){ try{ return el.hasAttribute(globalAttr); }catch(e){ return false; } },
      apply:function(el, decl){
        var a=attrFor(decl);
        if(a===null) return false;
        try{
          var inline=el.getAttribute('style');
          if(inline && inline.indexOf('!important')>=0) return false;
          el.setAttribute(globalAttr,''); el.setAttribute(a,'');
          return true;
        }catch(e){ return false; }
      },
      stats:function(){ var n=0, s=0;
        for(var k in rules) n++;
        for(var j in statics) if(statics[j]===1) s++;
        return {attr:globalAttr, rules:n, statics:s, adopted:!!sheet, fallback:!!fallback}; }
    };
  })();

  W.__abObs = W.__abObs || (function(){
    var subs=[], mo=null, attached=false, poll=0, resumeAt=0;
    var pending=false, batch=[], score=0, frameStart=0, overflowed=false;
    var SCORE_LIMIT=900, FRAME_MS=1000, POLL_MS=500, CALM_MS=10000, MAX_BATCH=2000;
    function soon(fn){
      try{ if(W.requestIdleCallback) return W.requestIdleCallback(fn,{timeout:250}); }catch(e){}
      return setTimeout(fn,40);
    }
    function deliver(){
      pending=false;
      var added = (overflowed || !batch.length) ? null : batch;
      batch = []; overflowed=false;
      for(var i=0;i<subs.length;i++){ try{ subs[i](added); }catch(e){} }
    }
    function schedule(){ if(pending) return; pending=true; soon(deliver); }
    function attach(){
      if(attached) return;
      try{
        mo=new MutationObserver(onRecords);
        mo.observe(document.documentElement,
                   {childList:true,subtree:true,attributeFilter:['id','class','href']});
        attached=true; frameStart=Date.now(); score=0;
      }catch(e){}
    }
    function detach(){
      if(mo){ try{ mo.disconnect(); }catch(e){} }
      attached=false; batch=[]; overflowed=true; resumeAt=Date.now()+CALM_MS;
      if(poll) return;
      poll=setInterval(function(){
        if(Date.now()>=resumeAt){ clearInterval(poll); poll=0; attach(); }
        schedule();
      }, POLL_MS);
    }
    function onRecords(recs){
      var now=Date.now();
      if(now>frameStart+FRAME_MS){ frameStart=now; score=0; }
      score+=recs.length;
      for(var i=0;i<recs.length;i++){
        var a=recs[i].addedNodes;
        for(var j=0;a&&j<a.length;j++){
          if(a[j].nodeType!==1) continue;
          if(batch.length>=MAX_BATCH){ overflowed=true; break; }
          batch.push(a[j]);
        }
      }
      if(score>SCORE_LIMIT) detach();
      schedule();
    }
    W.__abObsState = function(){ return {attached:attached, polling:!!poll, subs:subs.length,
                                         score:score, batch:batch.length, overflowed:overflowed}; };
    return function(fn){
      if(typeof fn!=='function') return;
      subs.push(fn);
      attach();
      try{ fn(null); }catch(e){}
    };
  })();
  function pv(v){
    var s=String(v);
    switch(s){
      case 'true': return true; case 'false': return false; case 'null': return null; case 'undefined': return undefined;
      case '': case "''": case '""': case 'emptyStr': return '';
      case 'emptyArr': case '[]': return []; case 'emptyObj': case '{}': return {};
      case 'noopFunc': return function(){}; case 'trueFunc': return function(){ return true; }; case 'falseFunc': return function(){ return false; };
      case 'noopCallbackFunc': return function(){ return function(){}; };
      case 'throwFunc': return function(){ throw ''; };
      case 'noopPromiseResolve': return function(){ return Promise.resolve(new Response('')); };
      case 'noopPromiseReject': return function(){ return Promise.reject(); };
    }
    if(/^-?\d+(\.\d+)?$/.test(s)) return Number(s);
    if(s.slice(0,5)==='json:'){ try{ return JSON.parse(s.slice(5)); }catch(e){ return NOVALUE; } }
    if(/^[{["]/.test(s)){
      var o; try{ o=JSON.parse(s); }catch(e){ return s.charAt(0)==='"'?s:NOVALUE; }
      return (o&&typeof o==='object'&&!Array.isArray(o)&&'value' in o&&Object.keys(o).length===1)?o.value:o;
    }
    return s; }
  function wrapped(v,as){
    var kind=String(as||'').replace(/^as(?=[A-Z])/,'').toLowerCase();
    if(kind==='function') return function(){ return v; };
    if(kind==='callback') return function(){ return function(){ return v; }; };
    if(kind==='resolved') return Promise.resolve(v);
    if(kind==='rejected') return Promise.reject(v);
    return v;
  }
  function otherKind(a,b){ return a!=null&&b!=null&&typeof a!==typeof b; }
  var CHAINS = new WeakMap();
  function chainRec(owner,p){
    var m = CHAINS.get(owner); if(!m){ m = new Map(); CHAINS.set(owner,m); }
    var rec = m.get(p);
    if(rec) return rec;
    rec = { has:false, val:undefined, kids:[], leaf:false, leafVal:undefined, force:false };
    try{ var d = Object.getOwnPropertyDescriptor(owner,p);
         if(d && 'value' in d){ rec.has = true; rec.val = d.value; } }catch(e){}
    try{
      Object.defineProperty(owner,p,{ configurable:true,
        get:function(){ return rec.leaf ? rec.leafVal : rec.val; },
        set:function(nv){
          rec.has = true; rec.val = nv;
          if(rec.leaf){ if(rec.force || !otherKind(nv,rec.leafVal)) return; rec.leaf = false; }
          if(nv && (typeof nv==='object' || typeof nv==='function'))
            for(var i=0;i<rec.kids.length;i++){ try{ rec.kids[i](nv); }catch(e){} }
        }});
    }catch(e){ rec.broken = true; }
    m.set(p,rec);
    return rec;
  }
  function setConstantOf(args,force){
    var raw=args[1]===undefined?'':args[1], v=pv(raw), third=args[2];
    if(v===NOVALUE||(third&&!/^(as|runAt)$/.test(third))) return;
    v=wrapped(v,named(args,'as',2)||args[3]);
    runAt(named(args,'runAt',2),function(){
      eachOwner(args[0],function(owner,p){
        var cur; try{ cur=owner[p]; }catch(e){}
        if(!force&&otherKind(cur,v)) return;
        var rec=chainRec(owner,p);
        if(rec.broken){ try{ owner[p]=v; }catch(e){} return; }
        rec.leaf=true; rec.leafVal=v; rec.force=force;
      });
    });
  }
  function setConstant(){ setConstantOf(arguments,false); }
  function trustedSet(){ setConstantOf(arguments,true); }
  function aopr(chain){
    eachOwner(chain,function(o,p){
      Object.defineProperty(o,p,{configurable:false,get:function(){ throw new ReferenceError(p); },set:noop});
    });
  }
  function removeAttr(attrs,sel,when){ var a=String(attrs).split(/\s*\|\s*/);
    function run(){ try{ var els=document.querySelectorAll(sel||'['+a.join('],[')+']');
      for(var i=0;i<els.length;i++)for(var j=0;j<a.length;j++)if(els[i].hasAttribute(a[j]))els[i].removeAttribute(a[j]); }catch(e){} }
    runAt(/\bcomplete\b/.test(String(when||''))?'complete':'',function(){ W.__abObs(run); }); }
  function removeClass(classes,sel,when){ var a=String(classes).split(/\s*\|\s*/);
    function run(){ try{ var els=document.querySelectorAll(sel||a.map(function(c){return '.'+c;}).join(','));
      for(var i=0;i<els.length;i++)for(var j=0;j<a.length;j++)
        if(els[i].classList.contains(a[j])) els[i].classList.remove(a[j]); }catch(e){} }
    runAt(/\bcomplete\b/.test(String(when||''))?'complete':'',function(){ W.__abObs(run); }); }
  function hasPath(o,path,i){ if(o==null)return false; if(i>=path.length)return true;
    var k=path[i];
    if(/^(\[-?\]|\{-?\}|\*)$/.test(k)){ if(typeof o!=='object')return false; if(k.charAt(0)==='['&&!Array.isArray(o))return false;
      for(var kk in o) if(i===path.length-1||hasPath(o[kk],path,i+1))return true; return false; }
    if(!(typeof o==='object'))return false; if(!(k in o))return false; return i===path.length-1||hasPath(o[k],path,i+1); }
  function prunePath(o,path,i){ if(o==null||typeof o!=='object')return;
    var k=path[i];
    if(i===path.length-1){
      if(k==='[]'||k==='*'){ if(Array.isArray(o)){o.length=0;} else {for(var kk in o)delete o[kk];} }
      else if(Array.isArray(o)){ var idx=parseInt(k,10); if(!isNaN(idx))o.splice(idx,1); }
      else if(k in o) delete o[k];
      return; }
    if(k==='[-]'){ if(Array.isArray(o)){ for(var a=o.length-1;a>=0;a--){ if(hasPath(o[a],path,i+1))o.splice(a,1); } } return; }
    if(k==='{-}'){ for(var gone in o){ if(hasPath(o[gone],path,i+1))delete o[gone]; } return; }
    if(k==='[]'||k==='*'||k==='{}'){ if(Array.isArray(o)){ for(var b=0;b<o.length;b++)prunePath(o[b],path,i+1); }
      else { for(var key in o)prunePath(o[key],path,i+1); } return; }
    prunePath(o[k],path,i+1); }
  function pathsOf(s){ return String(s==null?'':s).split(/\s+/).filter(Boolean).map(function(p){ return p.split('.'); }); }
  function makePruner(props,needles){
    var list=pathsOf(props), must=pathsOf(needles);
    if(list.length&&list[0][0]==='$') list=[];
    return function(o){
      for(var n=0;n<must.length;n++) if(!hasPath(o,must[n],0)) return o;
      for(var i=0;i<list.length;i++){ try{ prunePath(o,list[i],0); }catch(e){} }
      return o; }; }
  function jsonPrune(props,needles,third){
    var prune=makePruner(props,needles), stack=stackMatch(named(arguments,'stackToMatch',2)||(arguments.length===3?third:''));
    function clean(r){ try{ if(r&&typeof r==='object'&&(!stack||stack())) prune(r); }catch(e){} return r; }
    try{ JSON.parse=new Proxy(JSON.parse,{apply:function(t,th,a){ return clean(Reflect.apply(t,th,a)); }}); }catch(e){}
    try{ Response.prototype.json=new Proxy(Response.prototype.json,{apply:function(t,th,a){
      return Reflect.apply(t,th,a).then(clean); }}); }catch(e){} }
  function rcv(th){ return (th===undefined||th===null)?W:th; }
  function requestRule(props){
    var s=String(props==null?'':props).trim(), out=[];
    if(s===''||s==='*') return { any:true, test:function(){ return true; } };
    var parts=/^\/.*\/[imsu]*$/.test(s)&&!/\s\w+:/.test(s)?[s]:s.split(/\s+/);
    for(var i=0;i<parts.length;i++){
      var m=/^(url|method|mode|credentials|cache|redirect|referrer|referrerPolicy|integrity|keepalive|destination|body):([\s\S]*)$/.exec(parts[i]);
      out.push([m?m[1]:'url',needleOf(m?m[2]:parts[i])]);
    }
    return { any:false, test:function(req){
      for(var i=0;i<out.length;i++){
        var v=req[out[i][0]]; if(v===undefined||v===null) v=out[i][0]==='method'?'GET':'';
        if(!out[i][1].test(v)) return false;
      }
      return true; } };
  }
  function requestOf(a){
    var first=a[0], req={}, src=[first&&typeof first==='object'&&!(first instanceof URL)?first:null,a[1]];
    ['method','mode','credentials','cache','redirect','referrer','referrerPolicy','integrity','keepalive','destination','body'].forEach(function(k){
      for(var i=0;i<src.length;i++){ try{ if(src[i]&&src[i][k]!==undefined&&typeof src[i][k]!=='object') req[k]=src[i][k]; }catch(e){} } });
    try{ req.url=src[0]?String(first.url||''):String(first||''); }catch(e){ req.url=''; }
    return req;
  }
  function urlMatcher(props){ var rule=requestRule(props); return function(u,method){ return rule.test({url:String(u),method:method}); }; }
  function contentOf(kind){
    var s=String(kind==null?'':kind), m=/^length:(\d+)(?:-(\d+))?$/.exec(s), size=s==='true'?10:0;
    if(s==='emptyObj') return '{}'; if(s==='emptyArr') return '[]';
    if(m){ size=+m[1]; if(m[2]) size+=Math.floor(Math.random()*Math.max(0,+m[2]-size)); }
    if(size>0){ var out=''; size=Math.min(size,500000); while(out.length<size) out+=Math.random().toString(36).slice(2); return out.slice(0,size); }
    return /^[{[]/.test(s)?s:'';
  }
  function bodyEditor(pattern,replacement,includes){
    var re=pattern==='*'?/^[\s\S]*$/:toRe(pattern,true), put=replacement===undefined?'':String(replacement), need=needleOf(includes);
    return function(s){ return need.test(s)?s.replace(re,put):s; };
  }
  function replFetch(pattern,replacement,props){
    if(!pattern||typeof W.fetch!=='function') return;
    var edit=bodyEditor(pattern,replacement,named(arguments,'includes',3)), rule=requestRule(props);
    try{
      W.fetch=new Proxy(W.fetch,{apply:function(F,thisArg,args){
        var hit=false; try{ hit=rule.test(requestOf(args)); }catch(e){}
        var p=Reflect.apply(F,rcv(thisArg),args);
        if(!hit) return p;
        return p.then(function(resp){
          try{ var clone=resp.clone();
            return clone.text().then(function(t){
              var nt; try{ nt=edit(t); }catch(e){ nt=t; }
              if(nt===t) return resp;
              var init={status:resp.status,statusText:resp.statusText,headers:resp.headers};
              var nr=new Response(nt,init);
              try{Object.defineProperty(nr,'url',{value:resp.url});}catch(e){}
              return nr;
            }).catch(function(){return resp;});
          }catch(e){ return resp; }
        });
      }});
    }catch(e){} }
  function replXhr(pattern,replacement,props){
    if(!pattern) return;
    var edit=bodyEditor(pattern,replacement,named(arguments,'includes',3)), match=urlMatcher(props);
    try{
      var P=XMLHttpRequest.prototype;
      var dText=Object.getOwnPropertyDescriptor(P,'responseText');
      var dResp=Object.getOwnPropertyDescriptor(P,'response');
      P.open=new Proxy(P.open,{apply:function(O,xhr,a){
        try{
          if(match(a[1]||'',a[0])){
            var wrap=function(desc,key){
              if(!desc||!desc.get)return null;
              return function(){ var v=desc.get.call(this);
                if(typeof v!=='string')return v;
                var c = this[key];
                if(c && c.src===v) return c.out;
                var out; try{ out = edit(v); }catch(e){ return v; }
                try{ this[key] = {src:v,out:out}; }catch(e){}
                return out; };
            };
            var gT=wrap(dText,"__abRT"), gR=wrap(dResp,"__abRR");
            if(gT) Object.defineProperty(xhr,'responseText',{configurable:true,get:gT});
            if(gR) Object.defineProperty(xhr,'response',{configurable:true,get:gR});
          }
        }catch(e){}
        return Reflect.apply(O,xhr,a); }}); }catch(e){} }
  function jsonPruneFetch(props,needles,third){
    var where=named(arguments,'propsToMatch',2), prune=makePruner(props,needles), match=urlMatcher(where!==undefined?where:third);
    try{ if(typeof W.fetch!=='function')return;
      W.fetch=new Proxy(W.fetch,{apply:function(F,thisArg,args){ var url='';
        try{ url=(typeof args[0]==='string')?args[0]:(args[0]&&args[0].url)||''; }catch(e){}
        var p=Reflect.apply(F,rcv(thisArg),args);
        if(!match(url)) return p;
        return p.then(function(resp){
          try{ var clone=resp.clone();
            return clone.text().then(function(t){
              var o; try{o=JSON.parse(t);}catch(e){return resp;}
              try{prune(o);}catch(e){return resp;}
              var nr=new Response(JSON.stringify(o),{status:resp.status,statusText:resp.statusText,headers:resp.headers});
              try{Object.defineProperty(nr,'url',{value:resp.url});}catch(e){}
              return nr;
            }).catch(function(){return resp;});
          }catch(e){return resp;} });
      }});
    }catch(e){} }
  function acs(chain,needle,context){
    var text=needleOf(needle), from=needleOf(context);
    function source(s){
      var t=s.textContent||''; if(t.trim()) return t;
      var m=/^data:([^,]*),([\s\S]+)$/.exec(s.src||''); if(!m) return '';
      try{ return /;base64/i.test(m[1])?atob(m[2]):decodeURIComponent(m[2]); }catch(e){ return ''; }
    }
    function check(p){
      var s=document.currentScript; if(!s||s===ME) return;
      if(!from.any&&!from.test(s.src||'')) return;
      if(!text.any&&!text.test(source(s))) return;
      throw new ReferenceError(p);
    }
    eachOwner(chain,function(o,p){ guardProperty(o,p,check,true); });
  }
  function fakeWindow(seconds){
    var w={ closed:false, opener:null, name:'', length:0, close:function(){ w.closed=true; }, focus:noop, blur:noop, postMessage:noop,
            addEventListener:noop, removeEventListener:noop, moveTo:noop, resizeTo:noop, location:{ href:'about:blank', assign:noop, replace:noop, reload:noop } };
    w.window=w.self=w.top=w.parent=w;
    try{ w.document=document.implementation.createHTMLDocument(''); }catch(e){}
    if(seconds>0) setTimeout(function(){ w.closed=true; },seconds*1000);
    return w;
  }
  function nowoif(needle,delay){
    var raw=String(needle==null?'':needle), wait=String(delay==null?'':delay);
    if((raw==='0'||raw==='1')&&wait!==''&&isNaN(parseFloat(wait))){ raw=(raw==='0'?'!':'')+wait; wait=''; }
    var n=needleOf(raw);
    try{ W.open=new Proxy(W.open,{apply:function(t,th,a){
      var hit=false; try{ hit=n.test(Array.prototype.join.call(a,' ')); }catch(e){}
      if(hit) return wait===''?null:fakeWindow(parseFloat(wait)||0);
      return Reflect.apply(t,rcv(th),a); }}); }catch(e){} }
  function jsonPruneXhr(props,needles,third){
    var where=named(arguments,'propsToMatch',2), prune=makePruner(props,needles), match=urlMatcher(where!==undefined?where:third);
    try{
      var P = XMLHttpRequest.prototype;
      var dText = Object.getOwnPropertyDescriptor(P,'responseText');
      var dResp = Object.getOwnPropertyDescriptor(P,'response');
      P.open = new Proxy(P.open,{apply:function(O,xhr,a){
        var u=a[1];
        try{
          if(match(u||'')){
            var mk = function(desc,isText){
              if(!desc||!desc.get) return null;
              return function(){
                var v = desc.get.call(this);
                if(isText){
                  if(typeof v!=='string') return v;
                  if(this.__abPT && this.__abPT.src===v) return this.__abPT.out;
                  var o; try{ o=JSON.parse(v); }catch(e){ return v; }
                  try{ prune(o); }catch(e){ return v; }
                  var out = JSON.stringify(o);
                  try{ this.__abPT = {src:v,out:out}; }catch(e){}
                  return out;
                }
                if(v && typeof v==='object'){ try{ prune(v); }catch(e){} return v; }
                if(typeof v==='string'){
                  if(this.__abPR && this.__abPR.src===v) return this.__abPR.out;
                  var o2; try{ o2=JSON.parse(v); }catch(e){ return v; }
                  try{ prune(o2); }catch(e){ return v; }
                  var out2 = JSON.stringify(o2);
                  try{ this.__abPR = {src:v,out:out2}; }catch(e){}
                  return out2;
                }
                return v;
              };
            };
            var gT = mk(dText,true), gR = mk(dResp,false);
            if(gT) Object.defineProperty(xhr,'responseText',{configurable:true,get:gT});
            if(gR) Object.defineProperty(xhr,'response',{configurable:true,get:gR});
          }
        }catch(e){}
        return Reflect.apply(O,xhr,a); }}); }catch(e){} }
  function boostTimer(name,needle,delay,boost){
    var n=needleOf(needle), every=String(delay)==='*', d=parseInt(delay,10), b=parseFloat(boost);
    if(!isFinite(d)) d=1000;
    b=isNaN(b)?0.05:Math.min(Math.max(b,0.001),50);
    try{ W[name]=new Proxy(W[name],{apply:function(t,th,a){
      try{ if((every||Number(a[1])===d)&&n.test(textOf(a[0]))) a[1]=a[1]*b; }catch(e){}
      return Reflect.apply(t,rcv(th),a); }}); }catch(e){}
  }
  function adjustSetTimeout(needle,delay,boost){ boostTimer('setTimeout',needle,delay,boost); }
  function toRe(s,all){ if(!s)return /.?/;
    if(s.length>1&&s.charAt(0)==='/'){ var k=s.lastIndexOf('/');
      if(k>0){ var body=s.slice(1,k), fl=s.slice(k+1);
        if(/^[gimsuy]*$/.test(fl)){
          try{ return new RegExp(body, all?fl.replace(/[^gimsu]/g,''):fl.replace(/[^imsu]/g,'')); }catch(e){} } } }
    return new RegExp(s.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')); }
  function aopw(chain){
    eachOwner(chain,function(o,p){
      var value=o[p];
      Object.defineProperty(o,p,{configurable:false,get:function(){ return value; },set:function(){ throw new ReferenceError(p); }});
    });
  }
  function blockTimer(name,needle,delay){
    var n=needleOf(needle), d=delayOf(delay);
    if(n.any&&d.any) return;
    try{ W[name]=new Proxy(W[name],{apply:function(t,th,a){
      try{ if(n.test(textOf(a[0]))&&d.test(a[1])) a[0]=function(){}; }catch(e){}
      return Reflect.apply(t,rcv(th),a); }}); }catch(e){}
  }
  function nostif(needle,delay){ blockTimer('setTimeout',needle,delay); }
  function nosiif(needle,delay){ blockTimer('setInterval',needle,delay); }
  function norafif(needle){ blockTimer('requestAnimationFrame',needle,''); }
  function removeCookie(needle){
    var re=toRe(needle), past='=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/';
    function sweep(){ try{
      var cs=document.cookie.split(';'), ps=location.hostname.split('.');
      for(var i=0;i<cs.length;i++){
        var n=cs[i].split('=')[0].trim(); if(!n||(needle&&!re.test(n))) continue;
        document.cookie=n+past;
        for(var k=0;k<ps.length-1;k++) document.cookie=n+past+'; domain=.'+ps.slice(k).join('.');
      } }catch(e){} }
    var last=0, times=String(named(arguments,'when',1)||'').split(/\s+/).filter(Boolean);
    sweep();
    try{ on.call(W,'load',sweep); on.call(W,'beforeunload',sweep); }catch(e){}
    times.forEach(function(t){ on.call(document,t,function(){ var now=Date.now(); if(now-last>100){ last=now; sweep(); } },{passive:true}); });
  }
  var NOXHR = null;
  function noXhrIf(props,kind){
    var rule=requestRule(props); if(rule.any&&String(props||'')!=='*') return;
    rule.kind=kind;
    if(NOXHR){ NOXHR.push(rule); return; }
    NOXHR=[rule];
    var hits=new WeakMap();
    function fixed(o,k,v){ try{ Object.defineProperty(o,k,{value:v,configurable:true}); }catch(e){} }
    try{
      XMLHttpRequest.prototype.open=new Proxy(XMLHttpRequest.prototype.open,{apply:function(t,th,a){
        try{
          hits.delete(th);
          var req={url:String(a[1]||''),method:String(a[0]||'')};
          for(var i=0;i<NOXHR.length;i++) if(NOXHR[i].test(req)){ hits.set(th,{url:req.url,kind:NOXHR[i].kind}); break; }
        }catch(e){}
        return Reflect.apply(t,th,a); }});
      XMLHttpRequest.prototype.send=new Proxy(XMLHttpRequest.prototype.send,{apply:function(t,th,a){
        var hit=hits.get(th); if(!hit) return Reflect.apply(t,th,a);
        var body=contentOf(hit.kind), type=th.responseType, value=body;
        if(type==='json'){ value={}; try{ value=JSON.parse(body||'{}'); }catch(e){} }
        else if(type==='arraybuffer') value=new ArrayBuffer(0);
        else if(type==='blob') value=new Blob([]);
        else if(type==='document') value=new DOMParser().parseFromString('','text/html');
        fixed(th,'readyState',4); fixed(th,'status',200); fixed(th,'statusText','OK'); fixed(th,'responseURL',hit.url);
        fixed(th,'response',value); if(type===''||type==='text') fixed(th,'responseText',body);
        setTimeout(function(){ ['readystatechange','load','loadend'].forEach(function(n){ try{ th.dispatchEvent(new Event(n)); }catch(e){} }); },1);
      }});
    }catch(e){}
  }
  function preventDomBypass(target,needle){
    var t=String(target||'Node.prototype.appendChild');
    var parts=t.split('.'); var meth=parts.pop();
    var owner=W; for(var i=0;i<parts.length;i++){ try{ owner=owner[parts[i]]; }catch(e){ owner=null; } if(!owner)return; }
    try{
      owner[meth]=new Proxy(owner[meth],{apply:function(f,th,a){
        var node=a[0];
        var r=Reflect.apply(f,th,a);
        try{
          if(node && node.tagName==='IFRAME' && node.contentWindow){
            var cw=node.contentWindow;
            var props=String(needle||'').split(/[|\s]+/).filter(Boolean);
            for(var j=0;j<props.length;j++){
              var chain=props[j].split('.');
              var srcO=W, dstO=cw, ok=true;
              for(var k=0;k<chain.length-1;k++){ srcO=srcO&&srcO[chain[k]]; dstO=dstO&&dstO[chain[k]]; if(!srcO||!dstO){ok=false;break;} }
              if(ok){ try{ dstO[chain[chain.length-1]] = srcO[chain[chain.length-1]]; }catch(e){} }
            }
          }
        }catch(e){}
        return r; }});
    }catch(e){}
  }
  var NOFETCH=null;
  function preventFetch(props,kind,type){
    var rule=requestRule(props); if(rule.any&&String(props||'')!=='*') return;
    var how=String(type||''); if(/^\s*\{/.test(how)){ try{ how=JSON.parse(how).type||''; }catch(e){ how=''; } }
    rule.kind=kind; rule.type=/^(opaque|cors|basic|default|error)$/.test(how)?how:'';
    if(NOFETCH){ NOFETCH.push(rule); return; }
    NOFETCH=[rule];
    try{
      if(typeof W.fetch!=='function') return;
      W.fetch=new Proxy(W.fetch,{apply:function(F,th,a){
        var req; try{ req=requestOf(a); }catch(e){ return Reflect.apply(F,rcv(th),a); }
        for(var i=0;i<NOFETCH.length;i++){
          var r=NOFETCH[i];
          if(!r.test(req)) continue;
          var body=contentOf(r.kind);
          var res=new Response(body,{status:200,statusText:'OK',headers:{'Content-Type':/^[{[]/.test(body)?'application/json':'text/plain'}});
          var set={ url:req.url }; if(r.type) set.type=r.type;
          if(r.type==='opaque'){ set.url=''; set.status=0; set.ok=false; set.statusText=''; }
          for(var k in set){ try{ Object.defineProperty(res,k,{value:set[k]}); }catch(e){} }
          return Promise.resolve(res);
        }
        return Reflect.apply(F,rcv(th),a); }});
    }catch(e){}
  }
  var AELD=null;
  function aeld(type,needle){
    var rule={ t:needleOf(type), h:needleOf(needle), on:String(named(arguments,'elements',2)||'') };
    if(rule.t.any&&rule.h.any&&!rule.on) return;
    if(AELD){ AELD.push(rule); return; }
    AELD=[rule];
    function owns(target,where){
      if(!where) return true;
      if(where==='window') return target===W||target===undefined||target===null;
      if(where==='document') return target===document;
      try{ return !!(target&&target.matches&&target.matches(where)); }catch(e){ return false; }
    }
    try{
      EventTarget.prototype.addEventListener=new Proxy(EventTarget.prototype.addEventListener,{
        apply:function(f,th,a){
          try{
            var t=String(a[0]||''), h=a[1];
            h=textOf(h&&typeof h==='object'&&typeof h.handleEvent==='function'?h.handleEvent:h);
            for(var i=0;i<AELD.length;i++)
              if(AELD[i].t.test(t) && AELD[i].h.test(h) && owns(th,AELD[i].on)) return undefined;
          }catch(e){}
          return Reflect.apply(f,rcv(th),a); }});
    }catch(e){}
  }
  var GUARD=null;
  function storageGuard(){
    if(GUARD) return GUARD;
    GUARD={ local:Object.create(null), session:Object.create(null) };
    try{
      Storage.prototype.setItem=new Proxy(Storage.prototype.setItem,{apply:function(f,th,a){
        try{
          var g = (th===W.localStorage) ? GUARD.local
                : (th===W.sessionStorage) ? GUARD.session : null;
          var k = String(a[0]);
          if(g && Object.prototype.hasOwnProperty.call(g,k))
            return Reflect.apply(f,th,[k,g[k]]);
        }catch(e){}
        return Reflect.apply(f,th,a); }});
    }catch(e){}
    return GUARD;
  }
  function expandValue(value){
    return String(value).split('$now$').join(String(Date.now()))
      .split('$currentDate$').join(Date())
      .split('$currentISODate$').join(new Date().toISOString());
  }
  function cookieName(name){
    var n=String(name);
    return /[^!#$%&'*+\-.0-9A-Z[\]^_`a-z|~]/.test(n) ? encodeURIComponent(n) : n;
  }
  function trustedCookieName(name){
    var n=String(name);
    return /[;=\s]/.test(n) ? encodeURIComponent(n) : n;
  }
  function cookieValue(value){
    var v=expandValue(value);
    return /[^ -:<-[\]-~]/.test(v) ? encodeURIComponent(v) : v;
  }
  function setStorageItem(store,which,key,value,trusted){
    try{
      var v=expandValue(value), out;
      if(v==='undefined'||v==='$remove$') out=null;
      else if(v==='emptyArr') out='[]'; else if(v==='emptyObj') out='{}'; else if(v==='emptyStr'||v==="''") out='';
      else if(trusted||/^[A-Za-z][A-Za-z_-]{0,24}$/.test(v)) out=v;
      else if(/^-?\d+$/.test(v) && Math.abs(+v)<=32767) out=v;
      else if(/^\{[\s\S]*\}$/.test(v) || /^\[[\s\S]*\]$/.test(v) || v==='') out=v;
      else return;
      var g=storageGuard();
      var slot = which==='session' ? g.session : g.local;
      if(out===null){ delete slot[key]; store.removeItem(key); return; }
      slot[key]=out;
      store.setItem(key,out);
    }catch(e){}
  }
  function setLocalStorageItem(k,v){ try{ setStorageItem(W.localStorage,'local',k,v===undefined?'':v,false); }catch(e){} }
  function trustedSetLocalStorageItem(k,v){ try{ setStorageItem(W.localStorage,'local',k,v===undefined?'':v,true); }catch(e){} }
  function setSessionStorageItem(k,v){ try{ setStorageItem(W.sessionStorage,'session',k,v===undefined?'':v,false); }catch(e){} }
  function trustedSetSessionStorageItem(k,v){ try{ setStorageItem(W.sessionStorage,'session',k,v===undefined?'':v,true); }catch(e){} }
  function cookieIs(name,value){
    return document.cookie.split(';').some(function(c){ var i=c.indexOf('='); return c.slice(0,i).trim()===name&&c.slice(i+1).trim()===value; });
  }
  function writeCookie(name,value,path,domain,expires,reload){
    if(cookieIs(name,value)) return;
    document.cookie=name+'='+value+'; path='+(path||'/')+(domain?'; domain='+domain:'')+expires;
    if(!reload||!cookieIs(name,value)) return;
    try{ var mark='__abReload_'+name; if(sessionStorage.getItem(mark)) return; sessionStorage.setItem(mark,'1'); }catch(e){ return; }
    location.reload();
  }
  function cookieDomain(args,from){
    var d=named(args,'domain',from); if(d!==undefined) return d;
    return /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(String(args[from]||''))?args[from]:'';
  }
  function trustedCookie(args,reload){
    try{
      var ttl=args[2], exp='; expires='+new Date(Date.now()+31536000000).toUTCString();
      if(ttl){
        var m=/^(\d+)([smhd]?)$/.exec(String(ttl));
        if(m) exp='; expires='+new Date(Date.now()+(+m[1])*{ '':1000,'s':1000,'m':60000,'h':3600000,'d':86400000 }[m[2]]).toUTCString();
        else if(String(ttl)==='session') exp='';
        else if(String(ttl)==='1day') exp='; expires='+new Date(Date.now()+86400000).toUTCString();
      }
      writeCookie(trustedCookieName(args[0]),cookieValue(args[1]===undefined?'':args[1]),args[3],cookieDomain(args,4),exp,
                  reload||named(args,'reload',4)!==undefined);
    }catch(e){}
  }
  function trustedSetCookie(){ trustedCookie(arguments,false); }
  function trustedSetCookieReload(){ trustedCookie(arguments,true); }
  function pick(selector){
    var steps=selector.split(' >>> '), root=document, el=null;
    for(var i=0;i<steps.length;i++){
      el=root&&root.querySelector(steps[i]); if(!el) return null;
      root=el.shadowRoot;
    }
    return el;
  }
  function pageHolds(rule){
    return String(rule||'').split(/\s*,\s*/).filter(Boolean).every(function(part){
      var not=part.charAt(0)==='!'; if(not) part=part.slice(1);
      var m=/^(cookie|localStorage|containsText):([\s\S]*)$/.exec(part); if(!m) return true;
      var eq=m[2].indexOf('='), key=eq<0?m[2]:m[2].slice(0,eq), want=eq<0?null:m[2].slice(eq+1), n=needleOf(key), found=false;
      try{
        if(m[1]==='cookie') found=document.cookie.split(';').some(function(c){ var i=c.indexOf('=');
          return n.test(c.slice(0,i<0?c.length:i).trim())&&(want===null||needleOf(want).test(c.slice(i+1).trim())); });
        else if(m[1]==='localStorage'){ var v=W.localStorage.getItem(key); found=v!==null&&(want===null||needleOf(want).test(v)); }
        else return true;
      }catch(e){}
      return found!==not;
    });
  }
  function trustedClickElement(selectors,extra,delay,after){
    var list=String(selectors||'').split(/\s*,\s*(?![^(\[]*[)\]])/).filter(Boolean), i=0, tries=0, wait=Math.max(0,parseInt(delay,10)||0);
    if(!list.length||!pageHolds(extra)) return;
    var text=/(?:^|,)\s*containsText:([^,]*)/.exec(String(extra||'')), says=text?needleOf(text[1]):null;
    function step(){
      if(i>=list.length){
        var m=/^reloadAfterClick(?::(\d+))?$/.exec(String(after||''));
        if(m) setTimeout(function(){ location.reload(); },+(m[1]||500));
        return;
      }
      if(/^\d+$/.test(list[i])){ setTimeout(step,+list[i++]); return; }
      var el; try{ el=pick(list[i]); }catch(e){ i++; step(); return; }
      if(el&&(!says||says.test(el.textContent||''))){ i++; tries=0; try{ el.click(); }catch(e){} setTimeout(step,i<list.length?150:0); return; }
      if(++tries<=60) setTimeout(step,250);
    }
    setTimeout(step,wait);
  }
  function adjustSetInterval(needle,delay,boost){ boostTimer('setInterval',needle,delay,boost); }
  function plainCookie(args,reload){
    try{
      var v=String(args[1]===undefined?'':args[1]);
      if(v==='emptyArr') v='[]'; else if(v==='emptyObj') v='{}';
      else if(!/^([A-Za-z][A-Za-z_-]{0,24}|\d{1,10})$/.test(v)) return;
      writeCookie(cookieName(args[0]),v,args[2],cookieDomain(args,3),'; expires='+new Date(Date.now()+31536000000).toUTCString(),
                  reload||named(args,'reload',3)!==undefined);
    }catch(e){}
  }
  function setCookie(){ plainCookie(arguments,false); }
  function setCookieReload(){ plainCookie(arguments,true); }
  function preventElementSrcLoading(tag,needle){
    var t=String(tag||'').toLowerCase(); if(!t) return;
    var re=toRe(needle);
    var proto = t==='script'?HTMLScriptElement.prototype
              : t==='iframe'?HTMLIFrameElement.prototype
              : t==='img'?HTMLImageElement.prototype
              : t==='link'?HTMLLinkElement.prototype : null;
    if(!proto) return;
    var attr = t==='link' ? 'href' : 'src';
    try{
      var d=Object.getOwnPropertyDescriptor(proto,attr);
      if(!d||!d.set) return;
      Object.defineProperty(proto,attr,{ configurable:true, enumerable:d.enumerable,
        get:function(){ return this.__abSrc!==undefined ? this.__abSrc : d.get.call(this); },
        set:function(v){
          if(re.test(String(v))){
            this.__abSrc=v;
            var self=this;
            setTimeout(function(){ try{ self.dispatchEvent(new Event('load')); }catch(e){} },0);
            return;
          }
          d.set.call(this,v);
        }});
    }catch(e){}
    try{
      var sa=Element.prototype.setAttribute;
      Element.prototype.setAttribute=new Proxy(sa,{apply:function(f,th,a){
        try{
          if(th && String(th.tagName||'').toLowerCase()===t &&
             String(a[0]||'').toLowerCase()===attr && re.test(String(a[1]))) return;
        }catch(e){}
        return Reflect.apply(f,th,a); }});
    }catch(e){}
  }
  function nodeText(names,rule){
    var s=String(names||''), plain=s.toLowerCase(), byRe=/^\/.+\/[a-z]*$/.test(s)?new RegExp(s.slice(1,s.lastIndexOf('/')),'i'):null;
    if(!s) return;
    var STRUCTURAL={html:1,head:1,body:1,frameset:1}, left=parseInt(rule.count,10)||0, mo=null, policy=null, stopped=false;
    function write(n,text){
      try{ n.textContent=text; return; }catch(e){}
      try{ policy=policy||W.trustedTypes.createPolicy('p'+Math.random().toString(36).slice(2),{createScript:function(t){ return t; }});
           n.textContent=policy.createScript(text); }catch(e){}
    }
    function handle(n){
      if(stopped||n===ME) return;
      var name=String(n.nodeName||'').toLowerCase();
      if(STRUCTURAL[name]||(byRe?!byRe.test(name):name!==plain)) return;
      if(rule.parent&&!(n.parentElement&&n.parentElement.matches(rule.parent))) return;
      var before=n.textContent; if(!before) return;
      for(var i=0;i<rule.includes.length;i++) if(!rule.includes[i].test(before)) return;
      if(rule.excludes&&rule.excludes.test(before)) return;
      var after=rule.find?before.replace(rule.find,rule.put):rule.put;
      if(after===before) return;
      write(n,after);
      if(left&&--left===0) stop();
    }
    function walk(root){ var w=document.createTreeWalker(root,5), n; while((n=w.nextNode())) handle(n); }
    function take(records){
      for(var i=0;i<records.length;i++) for(var j=0,a=records[i].addedNodes;j<a.length;j++){
        try{ handle(a[j]); if(plain!=='script'&&a[j].nodeType===1&&a[j].firstChild) walk(a[j]); }catch(e){}
      }
    }
    function stop(){ if(stopped) return; if(mo){ take(mo.takeRecords()); mo.disconnect(); } stopped=true; }
    mo=new MutationObserver(take);
    mo.observe(document,{childList:true,subtree:true});
    if(document.documentElement) walk(document.documentElement);
    if(!rule.stay) runAt('interactive',function(){ if(rule.quitAfter) setTimeout(stop,rule.quitAfter); else stop(); });
  }
  function nodeRule(args,from,first){
    var inc=named(args,'includes',from), exc=named(args,'excludes',from);
    if(inc===undefined) inc=named(args,'condition',from);
    var list=[]; if(first) list.push(toRe(first)); if(inc) list.push(toRe(inc));
    return { includes:list, excludes:exc?toRe(exc):null, count:named(args,'sedCount',from), quitAfter:+named(args,'quitAfter',from)||0,
             stay:Array.prototype.indexOf.call(args,'stay',from)>=0, find:null, put:'' };
  }
  function rpnt(names,pat,rep){
    var rule=nodeRule(arguments,3); rule.put=rep===undefined?'':String(rep);
    if(!pat&&(!rule.put||!rule.includes.length)) return;
    if(pat) rule.find=/^\/.+\/[gimsu]*$/.test(pat)?toRe(pat,true):new RegExp(toRe(pat).source,'g');
    nodeText(names,rule);
  }
  function removeNodeText(names,pat){ if(pat) nodeText(names,nodeRule(arguments,2,pat)); }
  function agRemoveNodeText(names,pat,parent){
    if(!pat) return;
    var rule=nodeRule([],0,pat); rule.parent=parent; rule.quitAfter=5000; nodeText(names,rule);
  }
  function agReplaceNodeText(names,text,pat,rep){
    if(!pat) return;
    var rule=nodeRule([],0,text); rule.find=pat==='*'?null:toRe(pat,true); rule.put=rep===undefined?'':String(rep); rule.quitAfter=5000;
    nodeText(names,rule);
  }
  function aost(chain,needle){
    var stack=stackMatch(needle);
    eachOwner(chain,function(o,p){ guardProperty(o,p,function(){ if(!stack||stack()) throw new ReferenceError(p); },true); });
  }
  function hrefSanitizer(sel,attr,how){
    var steps=String(attr||'text').trim().split(/\s+/), source=steps[0], change=String(how||'');
    if(change==='base64decode') steps.push('-base64');
    function cut(raw,names){
      var u=new URL(raw,document.baseURI);
      if(!names.length) u.search=''; else names.forEach(function(n){ u.searchParams.delete(n); });
      return u.href;
    }
    function clean(a){ try{
      var raw=a.getAttribute('href'), out=null; if(!raw) return;
      if(change.indexOf('removeParam')===0) out=cut(raw,change.charAt(11)===':'?change.slice(12).split(','):(source.charAt(0)==='?'?[source.slice(1)]:[]));
      else if(change==='removeHash') out=raw.split('#')[0];
      else if(source==='text') out=(a.textContent||'').trim();
      else if(source.charAt(0)==='?'){
        var key=source.slice(1), u=new URL(raw,document.baseURI);
        out=key?u.searchParams.get(key):cut(raw,[]);
      } else if(source.charAt(0)==='[') out=a.getAttribute(source.slice(1,-1));
      for(var i=1;out&&i<steps.length;i++){
        if(steps[i]==='-base64') out=atob(out.replace(/-/g,'+').replace(/_/g,'/'));
        else if(steps[i].charAt(0)==='/'){ var m=toRe(steps[i]).exec(out); out=m?(m[1]===undefined?m[0]:m[1]):null; }
      }
      if(!out||out===raw) return;
      if(/^https?:/i.test(out)||out.charAt(0)==='/') a.setAttribute('href',out);
    }catch(e){} }
    function sweep(){ try{ var els=document.querySelectorAll(sel||'a[href]');
      for(var i=0;i<els.length;i++) clean(els[i]); }catch(e){} }
    W.__abObs(sweep);
  }
  function preventEvalIf(needle){
    var n=needleOf(needle); if(n.any) return;
    try{ W.eval=new Proxy(W.eval,{apply:function(t,th,a){
      try{ if(n.test(a[0])) return undefined; }catch(e){}
      return Reflect.apply(t,rcv(th),a); }}); }catch(e){}
  }
  function signatureOf(text){
    var parts=[], cur='', q='';
    for(var i=0;i<text.length;i++){
      var c=text.charAt(i);
      if(q){ if(c==='\\'){ cur+=c+text.charAt(++i); continue; } if(c===q) q=''; }
      else if((c==='"'||c==='/')&&!cur.trim()) q=c;
      else if(c==='|'){ parts.push(cur.trim()); cur=''; continue; }
      cur+=c;
    }
    parts.push(cur.trim());
    return parts.map(function(p){
      if(p==='') return null;
      if(p==='true'||p==='false'||p==='null'||p==='undefined'){ var v=pv(p); return function(a){ return a===v; }; }
      if(p.charAt(0)==='{'){ var want; try{ want=JSON.parse(p); }catch(e){ return function(){ return false; }; }
        return function(a){ if(a==null) return false; for(var k in want) if(String(a[k])!==String(want[k])) return false; return true; }; }
      var n=needleOf(/^".*"$/.test(p)?p.slice(1,-1):p);
      return function(a){ return a!==undefined&&n.test(a); };
    });
  }
  function suppressNativeMethod(path,signature,how,stackNeedle){
    var want=signatureOf(String(signature||'')), stack=stackMatch(stackNeedle), mode=String(how||'abort');
    hook(path,function(call){
      for(var i=0;i<want.length;i++) if(want[i]&&!want[i](call.args[i])) return;
      if(stack&&!stack()) return;
      if(mode==='prevent') return { result:undefined };
      if(mode==='abort'||mode==='throw') return { error:new ReferenceError(String(path).split('.').pop()) };
    });
  }
  function pruneArgument(path,argPos,prune,stack){
    hook(path,function(call){ var o=call.args[parseInt(argPos,10)||0]; if(o&&typeof o==='object'&&(!stack||stack())) prune(o); });
  }
  function pruneInboundObject(path,argPos,props,needles){ pruneArgument(path,argPos,makePruner(props,needles),null); }
  function agPruneInboundObject(path,props,needles,stackNeedle){ pruneArgument(path,0,makePruner(props,needles),stackMatch(stackNeedle)); }
  function editOf(text){
    var out=[], cur='';
    for(var i=1;i<text.length;i++){
      var c=text.charAt(i);
      if(c==='\\'){ var next=text.charAt(++i); cur+=out.length===1&&next==='/'?'/':c+next; continue; }
      if(c==='/'&&out.length<2){ out.push(cur); cur=''; continue; }
      cur+=c;
    }
    if(out.length<2) return null;
    try{ return { re:new RegExp(out[0],cur), put:out[1] }; }catch(e){ return null; }
  }
  function argumentRule(path,argPos,raw,condition,stackNeedle){
    var s=String(raw==null?'':raw), pos=String(argPos==null?'':argPos), n=needleOf(condition), stack=stackMatch(stackNeedle), next;
    if(pos==='') return;
    if(/^repl(ace)?:\//.test(s)){ var ed=editOf(s.slice(s.indexOf(':')+1)); if(!ed) return; next=function(v){ return String(v).replace(ed.re,ed.put); }; }
    else if(s.indexOf('add:')===0){ var by=parseFloat(s.slice(4)); if(isNaN(by)) return; next=function(v){ return Number(v)+by; }; }
    else { if(pv(s)===NOVALUE) return; next=function(){ return pv(s); }; }
    hook(path,function(call){
      var i=parseInt(pos,10)||0, own=pos==='this';
      if(!own&&i>=call.args.length) return;
      var v=own?call.self:call.args[i];
      if(!n.any&&!n.test(typeof v==='function'?textOf(v):v)) return;
      if(stack&&!stack()) return;
      if(own) call.self=next(v); else call.args[i]=next(v);
    });
  }
  function replaceArgument(path,argPos,raw){ argumentRule(path,argPos,raw,named(arguments,'condition',3),''); }
  function agReplaceArgument(path,argPos,raw,condition,stackNeedle){ argumentRule(path,argPos,raw,condition,stackNeedle); }
  function setAttr(sel,attr,value){
    var v=value===undefined?'':String(value), from=/^\[([^\]=]+)\]$/.exec(v);
    function run(){ try{ var els=document.querySelectorAll(sel);
      for(var i=0;i<els.length;i++){
        var want=from?els[i].getAttribute(from[1]):v;
        if(want!==null&&els[i].getAttribute(attr)!==want) els[i].setAttribute(attr,want);
      } }catch(e){} }
    W.__abObs(run);
  }
  function noAbDetect(){
    try{ W.FuckAdBlock=W.BlockAdBlock=function(){}; }catch(e){}
    var names=['fuckAdBlock','blockAdBlock','sniffAdBlock','adBlockDetected','adsBlocked'];
    function shim(){ return {
      check:function(){return false;},clearEvent:function(){return this;},
      on:function(){return this;},onDetected:function(){return this;},
      onNotDetected:function(cb){ try{ if(typeof cb==='function') setTimeout(cb,0); }catch(e){} return this; },
      setOption:function(){return this;},emitEvent:function(){return this;} }; }
    for(var i=0;i<names.length;i++){
      try{ Object.defineProperty(W,names[i],{configurable:true,get:shim,set:function(){}}); }catch(e){}
    }
  }
  function popadsDummy(){
    try{ Object.defineProperty(W,'PopAds',{value:{},writable:false,configurable:false}); }catch(e){}
    try{ Object.defineProperty(W,'popns',{value:{},writable:false,configurable:false}); }catch(e){}
  }
  function refreshDefuser(delay){
    runAt('interactive',function(){
      var m=document.querySelector('meta[http-equiv="refresh" i][content]'); if(!m) return;
      var s=parseFloat(delay===undefined||delay===''?m.getAttribute('content'):delay)||0;
      setTimeout(function(){ try{ W.stop(); }catch(e){} },Math.max(0,s*1000));
    });
  }
  function splitTop(src,from){
    var depth=0,q=0,i=from;
    for(;i<src.length;i++){
      var c=src.charAt(i);
      if(q){ if(c==='\\'){i++;continue;} if(c===q)q=0; continue; }
      if(c==='"'||c==="'"){ q=c; continue; }
      if(c==='['||c==='{'||c==='(')depth++;
      else if(c===']'||c==='}'||c===')')depth--;
      else if(depth===0&&(c==='='||c==='+')){
        if(c==='+'&&src.charAt(i+1)!=='=')continue;
        return i;
      }
    }
    return -1;
  }
  function matchBracket(src,start){
    var depth=0,q=0;
    for(var i=start;i<src.length;i++){
      var c=src.charAt(i);
      if(q){ if(c==='\\'){i++;continue;} if(c===q)q=0; continue; }
      if(c==='"'||c==="'"){ q=c; continue; }
      if(c==='[')depth++;
      else if(c===']'){ depth--; if(depth===0)return i; }
    }
    return -1;
  }
  function parseCond(body){
    var neg=false,i=0;
    if(body.charAt(i)==='?')i++;
    if(body.charAt(i)==='!'){ neg=true; i++; }
    var rest=body.slice(i);
    var deep=false;
    if(rest.slice(0,2)==='..'){ deep=true; rest=rest.slice(2); }
    else if(rest.charAt(0)==='.'){ rest=rest.slice(1); }
    var op=null,val=null,cut=-1;
    var ops=['==','*=','^=','=/','='];
    for(var k=0;k<ops.length;k++){
      var at=rest.indexOf(ops[k]);
      if(at>=0&&(cut<0||at<cut)){ cut=at; op=ops[k]; }
    }
    if(cut>=0){
      val=rest.slice(cut+(op==='=/'?1:op.length));
      rest=rest.slice(0,cut);
      if(op==='=/'){ op='=~'; }
      else { val=unquote(val); }
      if(op==='=~'){ val=toRe(val); }
    }
    if(!rest)return null;
    return {neg:neg,deep:deep,path:rest.split('.').filter(Boolean),op:op,val:val};
  }
  function unquote(v){
    v=String(v).trim();
    if(v.length>1&&(v.charAt(0)==='"'||v.charAt(0)==="'")&&v.charAt(v.length-1)===v.charAt(0))
      return v.slice(1,-1);
    return v;
  }
  function walk(node,path,i,out,deep){
    if(node==null||typeof node!=='object')return;
    if(i>=path.length){ out.push(node); return; }
    var key=path[i];
    if(deep){
      if(Object.prototype.hasOwnProperty.call(node,key)) walk(node[key],path,i+1,out,false);
      for(var k in node){ try{ if(node[k]&&typeof node[k]==='object') walk(node[k],path,i,out,true); }catch(e){} }
      return;
    }
    if(Array.isArray(node)){ for(var j=0;j<node.length;j++) walk(node[j],path,i,out,false); return; }
    if(!Object.prototype.hasOwnProperty.call(node,key))return;
    walk(node[key],path,i+1,out,false);
  }
  function resolvePath(root,path,deep){
    var out=[]; walk(root,path,0,out,!!deep); return out;
  }
  function condHolds(root,c){
    if(!c)return true;
    var parent=c.path.slice(0,-1), last=c.path[c.path.length-1];
    var owners=resolvePath(root,parent,c.deep);
    var found=false;
    for(var i=0;i<owners.length;i++){
      var o=owners[i];
      if(o==null||typeof o!=='object')continue;
      if(!Object.prototype.hasOwnProperty.call(o,last))continue;
      var v=o[last];
      if(c.op===null){ found=true; break; }
      var sv=String(v);
      if(c.op==='=='&&sv===c.val){ found=true; break; }
      if(c.op==='*='&&sv.indexOf(c.val)>=0){ found=true; break; }
      if(c.op==='^='&&sv.lastIndexOf(c.val,0)===0){ found=true; break; }
      if(c.op==='=~'&&c.val.test(sv)){ found=true; break; }
    }
    return c.neg ? !found : found;
  }
  function parseEditExpr(expr){
    var src=String(expr).trim();
    var guards=[],i=0;
    while(src.charAt(i)==='['){
      var end=matchBracket(src,i); if(end<0)return null;
      var inner=src.slice(i+1,end);
      if(inner.charAt(0)!=='?')break;
      var g=parseCond(inner); if(!g)return null;
      guards.push(g); i=end+1;
    }
    var rest=src.slice(i);
    var opAt=splitTop(rest,0);
    if(opAt<0)return null;
    var merge=rest.charAt(opAt)==='+';
    var pathPart=rest.slice(0,opAt);
    var valuePart=rest.slice(opAt+(merge?2:1)).trim();

    var filters=[],fi;
    while((fi=pathPart.indexOf('['))>=0){
      var fe=matchBracket(pathPart,fi); if(fe<0)return null;
      var fc=parseCond(pathPart.slice(fi+1,fe)); if(fc)filters.push(fc);
      pathPart=pathPart.slice(0,fi)+pathPart.slice(fe+1);
    }
    var deep=false;
    if(pathPart.slice(0,2)==='..'){ deep=true; pathPart=pathPart.slice(2); }
    else if(pathPart.charAt(0)==='.'){ pathPart=pathPart.slice(1); }
    var path=pathPart.split('.').filter(Boolean);
    if(path.length===0)return null;

    var value;
    if(merge){
      try{ value={kind:'merge',data:JSON.parse(valuePart)}; }catch(e){ return null; }
    } else if(valuePart.slice(0,5)==='repl('){
      var cfgText=valuePart.slice(5,valuePart.lastIndexOf(')'));
      var cfg; try{ cfg=JSON.parse(cfgText); }catch(e){ return null; }
      value={kind:'repl',re:toRe(cfg.regex||'',true),rep:cfg.replacement===undefined?'':cfg.replacement};
    } else {
      value={kind:'set',text:unquote(valuePart)};
    }
    return {guards:guards,filters:filters,path:path,deep:deep,value:value};
  }
  function expandTemplate(text){
    return String(text).replace(/\$\{now\}/g,function(){ return String(Date.now()); });
  }
  function applyEdit(root,plan){
    for(var g=0;g<plan.guards.length;g++) if(!condHolds(root,plan.guards[g])) return;
    var parent=plan.path.slice(0,-1), last=plan.path[plan.path.length-1];
    var owners=resolvePath(root,parent,plan.deep);
    for(var i=0;i<owners.length;i++){
      var o=owners[i];
      if(o==null||typeof o!=='object')continue;
      var target=null; try{ target=o[last]; }catch(e){}
      var ok=true;
      for(var f=0;f<plan.filters.length;f++){
        if(target==null||typeof target!=='object'||!condHolds(target,plan.filters[f])){ ok=false; break; }
      }
      if(!ok)continue;
      try{
        if(plan.value.kind==='merge'){
          var tgt=o[last];
          if(tgt==null||typeof tgt!=='object'){ tgt={}; o[last]=tgt; }
          for(var k in plan.value.data) tgt[k]=plan.value.data[k];
        } else if(plan.value.kind==='repl'){
          var cur=o[last]; if(typeof cur!=='string')continue;
          o[last]=cur.replace(plan.value.re,plan.value.rep);
        } else {
          o[last]=expandTemplate(plan.value.text);
        }
      }catch(e){}
    }
  }
  function editInboundObject(methodPath,argPos,expr){
    var plan=parseEditExpr(expr); if(!plan) return;
    hook(methodPath,function(call){ var o=call.args[parseInt(argPos,10)||0]; if(o&&typeof o==='object') applyEdit(o,plan); });
  }
  function googleIma3(){ __AB_IMA__ }
  var reg={ 'set-constant':setConstant,'set':setConstant,'abort-on-property-read':aopr,'aopr':aopr,
    'abort-on-property-write':aopw,'aopw':aopw,
    'abort-current-inline-script':acs,'acis':acs,'abort-current-script':acs,'acs':acs,
    'remove-attr':removeAttr,'ra':removeAttr,'remove-class':removeClass,'rc':removeClass,
    'json-prune':jsonPrune,'jsonprune':jsonPrune,'noeval':function(){W.eval=function(){};},
    'no-setTimeout-if':nostif,'nostif':nostif,'setTimeout-defuser':nostif,'std.js':nostif,
    'no-setInterval-if':nosiif,'nosiif':nosiif,'setInterval-defuser':nosiif,
    'remove-cookie':removeCookie,'cookie-remover':removeCookie,'remove-cookie.js':removeCookie,
    'trusted-replace-fetch-response':replFetch,'replace-fetch-response':replFetch,
    'trusted-replace-xhr-response':replXhr,'replace-xhr-response':replXhr,
    'json-prune-fetch-response':jsonPruneFetch,'json-prune-xhr-response':jsonPruneXhr,
    'no-window-open-if':nowoif,'nowoif':nowoif,'window.open-defuser':nowoif,
    'remove-node-text':removeNodeText,'rmnt':removeNodeText,
    'ag-remove-node-text':agRemoveNodeText,'ag-trusted-replace-node-text':agReplaceNodeText,
    'ag-trusted-prune-inbound-object':agPruneInboundObject,'ag-trusted-replace-argument':agReplaceArgument,
    'replace-node-text':rpnt,'rpnt':rpnt,'trusted-replace-node-text':rpnt,'trusted-rpnt':rpnt,
    'abort-on-stack-trace':aost,'aost':aost,
    'href-sanitizer':hrefSanitizer,
    'prevent-eval-if':preventEvalIf,'noeval-if':preventEvalIf,
    'trusted-suppress-native-method':suppressNativeMethod,
    'trusted-prune-inbound-object':pruneInboundObject,
    'trusted-edit-inbound-object':editInboundObject,
    'trusted-replace-argument':replaceArgument,
    'set-attr':setAttr,'trusted-set-attr':setAttr,
    'trusted-set':trustedSet,'trusted-set-constant':trustedSet,
    'trusted-rpfr':replFetch,
    'nobab':noAbDetect,'nofab':noAbDetect,'prevent-fab-3.2.0':noAbDetect,'prevent-bab':noAbDetect,'bab-defuser':noAbDetect,
    'popads-dummy':popadsDummy,'popads.net':popadsDummy,
    'refresh-defuser':refreshDefuser,'prevent-refresh':refreshDefuser,
    'no-requestAnimationFrame-if':norafif,'norafif':norafif,'prevent-requestAnimationFrame':norafif,
    'adjust-setTimeout':adjustSetTimeout,'nano-setTimeout-booster':adjustSetTimeout,'nano-stb':adjustSetTimeout,
    'adjust-setInterval':adjustSetInterval,'nano-setInterval-booster':adjustSetInterval,'nano-sib':adjustSetInterval,
    'no-xhr-if':noXhrIf,'noxhrif':noXhrIf,'prevent-xhr':noXhrIf,
    'prevent-fetch':preventFetch,'no-fetch-if':preventFetch,'nofif':preventFetch,
    'addEventListener-defuser':aeld,'aeld':aeld,'prevent-addEventListener':aeld,
    'set-local-storage-item':setLocalStorageItem,'trusted-set-local-storage-item':trustedSetLocalStorageItem,
    'set-session-storage-item':setSessionStorageItem,'trusted-set-session-storage-item':trustedSetSessionStorageItem,
    'trusted-set-cookie':trustedSetCookie,'trusted-set-cookie-reload':trustedSetCookieReload,
    'trusted-click-element':trustedClickElement,
    'prevent-setTimeout':nostif,'prevent-setInterval':nosiif,
    'prevent-window-open':nowoif,
    'set-cookie':setCookie,'set-cookie-reload':setCookieReload,
    'prevent-element-src-loading':preventElementSrcLoading,
    'google-ima3':googleIma3,'google-ima':googleIma3,
    'trusted-prevent-dom-bypass':preventDomBypass,'prevent-dom-bypass':preventDomBypass,
    'nowebrtc':function(){},'prevent-clipboard-write':function(){} };
  W.__abDone=[]; W.__abUnknown=[]; W.__abFailed=[];
  W.__abRun=function(name,args){
    var key=String(name).replace(/\.js$/,'');
    var bare=key.replace(/^(?:ubo|abp)-/,'');
    var f=reg[name]||reg[key]||reg[bare];
    if(!f){ try{W.__abUnknown.push(key);}catch(e){} return; }
    try{ f.apply(null,args||[]); try{W.__abDone.push(key);}catch(e){} }
    catch(err){ try{W.__abFailed.push(key+': '+err.message);}catch(e){} }
  };
})();
""";

    private const string Generic ="""
(function(){
  if(window.__abGen) return; window.__abGen=1;
  try {
    Object.defineProperty(window,'canRunAds',{get:function(){return true;},set:function(){},configurable:true});
    window.canShowAds=true; window.isAdBlockActive=false; window.adblockDetected=false; window.adBlockDetected=false;
    window.adsbygoogle=window.adsbygoogle||[]; try{window.adsbygoogle.loaded=true;}catch(e){}
    function FakeAB(){} FakeAB.prototype={on:function(){return this;},onDetected:function(){return this;},
      onNotDetected:function(cb){if(typeof cb==='function'){try{setTimeout(cb,0);}catch(e){}}return this;},
      check:function(){return this;},setOption:function(){return this;},emitEvent:function(){return this;},clearEvent:function(){return this;}};
    window.FuckAdBlock=window.BlockAdBlock=FakeAB; window.fuckAdBlock=window.blockAdBlock=new FakeAB();
    window.detectAdBlock=function(){return false;}; window.adblock=false;
  } catch(e){}
  try{
    var SLOWA=/(ad\s?-?block|adblokad|blokowani[ae] reklam|blokujesz reklamy|wy[lł][aą]cz.{0,20}(bloker|adblock)|disable.{0,20}ad\s?-?block|allow\s?list|zezw[oó]l na reklamy)/i;
    function widoczny(el){
      try{ var r=el.getBoundingClientRect(); var st=getComputedStyle(el);
        return r.width>200 && r.height>80 && st.display!=='none' && st.visibility!=='hidden' &&
               parseFloat(st.opacity||'1')>0.1; }catch(e){ return false; }
    }
    function selektor(el){
      try{
        if(el.id && /^[A-Za-z][\w-]*$/.test(el.id)) return '#'+el.id;
        var kl=(el.className&&typeof el.className==='string')?el.className.trim().split(/\s+/):[];
        kl=kl.filter(function(c){ return /^[A-Za-z][\w-]{2,}$/.test(c); }).slice(0,2);
        if(kl.length) return el.tagName.toLowerCase()+'.'+kl.join('.');
        return el.tagName.toLowerCase();
      }catch(e){ return ''; }
    }
    function szukaj(){
      try{
        if(sessionStorage.getItem('__abZgloszono')) return true;
        var kand=document.querySelectorAll('div,section,aside,dialog,tp-yt-paper-dialog');
        for(var i=0;i<kand.length && i<3000;i++){
          var el=kand[i];
          var st=getComputedStyle(el);
          var nakladka = st.position==='fixed' || st.position==='absolute' ||
                         el.tagName==='DIALOG' || el.getAttribute('role')==='dialog';
          if(!nakladka) continue;
          if(!widoczny(el)) continue;
          var t=(el.innerText||'').slice(0,600);
          if(t.length<20 || !SLOWA.test(t)) continue;
          var top=el;
          while(top.parentElement && top.parentElement!==document.body &&
                SLOWA.test((top.parentElement.innerText||'').slice(0,600))) top=top.parentElement;
          var sel=selektor(top);
          try{ sessionStorage.setItem('__abZgloszono','1'); }catch(e){}
          var u='https://report.adblocker.invalid/anti?host='+encodeURIComponent(location.hostname)+
                '&page='+encodeURIComponent(location.href.slice(0,300))+
                '&sel='+encodeURIComponent(sel)+
                '&txt='+encodeURIComponent(t.replace(/\s+/g,' ').slice(0,200));
          try{ (new Image()).src=u; }catch(e){}
          return true;
        }
      }catch(e){}
      return false;
    }
    var prob=0;
    var tm=setInterval(function(){ if(++prob>8 || szukaj()) clearInterval(tm); }, 1200);
    if(document.readyState!=='loading') setTimeout(szukaj,1500);
  }catch(e){}
  var SP=['sponsored','sponsorowane','gesponsert','commandité','patrocinado','sponsorisé','реклама','广告'];
  function hide(el){
    if(!el) return;
    var S=window.__abStyle;
    if(S){ if(S.marked(el)) return; if(S.apply(el,'display:none!important')) return; }
    if(el.style) el.style.setProperty('display','none','important');
  }
  function txt(el){ try{ var t='',w=document.createTreeWalker(el,NodeFilter.SHOW_TEXT,null),n,i=0;
    while((n=w.nextNode())&&i++<300){ var s=n.parentElement; if(!s)continue; var st=getComputedStyle(s);
      if(st&&(st.display==='none'||st.visibility==='hidden'))continue; t+=n.textContent; } return t.toLowerCase(); }
    catch(e){ return (el.textContent||'').toLowerCase(); } }
  function sponsored(el){ var a=((el.getAttribute&&el.getAttribute('aria-label'))||'').toLowerCase();
    for(var i=0;i<SP.length;i++)if(a.indexOf(SP[i])>=0)return true;
    var h=el.querySelector?el.querySelector('h3,h4,[role="link"] strong,a[role="link"]'):null;
    var p=h?txt(h):txt(el).slice(0,120); for(var j=0;j<SP.length;j++)if(p.indexOf(SP[j])>=0)return true; return false; }
  function facebook(){ if(!/facebook\./.test(location.hostname))return;
    var arts=document.querySelectorAll('[role="article"],[data-pagelet^="FeedUnit"],[aria-posinset]');
    for(var i=0;i<arts.length;i++){ var el=arts[i]; if(el.__ab)continue; el.__ab=1; if(sponsored(el))hide(el); } }
  function youtube(){ if(!/(^|\.)youtube(-nocookie)?\.com$/.test(location.hostname))return;
    var pop=document.querySelector('tp-yt-paper-dialog, ytd-popup-container tp-yt-paper-dialog');
    if(pop&&pop.querySelector&&pop.querySelector('ytd-enforcement-message-view-model')){ hide(pop);
      var bg=document.querySelector('tp-yt-iron-overlay-backdrop'); if(bg)hide(bg); }
    var players=document.querySelectorAll('.html5-video-player');
    for(var k=0;k<players.length;k++){
      var p=players[k]; var v=p.querySelector('video'); if(!v)continue;
      var showing=p.classList.contains('ad-showing')||p.classList.contains('ad-interrupting');
      if(!showing){
        if(v.__abMuted){ try{ v.muted=(v.__abMuted===2); }catch(e){} v.__abMuted=0; }
        continue; }
      var skip=p.querySelector('.ytp-ad-skip-button-modern,.ytp-ad-skip-button,.ytp-skip-ad-button');
      if(skip){ try{skip.click();}catch(e){} continue; }
      if(!v.__abMuted){ try{ v.__abMuted=v.muted?2:1; v.muted=true; }catch(e){} }
      var d=v.duration;
      if(isFinite(d)&&d>0){ try{ v.currentTime=d; }catch(e){} } } }
  var STATIC=['ins.adsbygoogle','[id^="google_ads_"]','[id^="div-gpt-ad"]','iframe[src*="/ads/"]',
    '[aria-label="Advertisement"]','[data-ad-preview]'];
  var STATIC_YT=['.video-ads','.ytp-ad-module','#player-ads','ytd-ad-slot-renderer','ytd-promoted-video-renderer',
    'ytd-in-feed-ad-layout-renderer','ytd-display-ad-renderer','ytd-promoted-sparkles-web-renderer','#masthead-ad',
    'ytd-companion-slot-renderer','ytd-enforcement-message-view-model','.ytd-enforcement-message-view-model'];
  function genericFallback(){ for(var i=0;i<STATIC.length;i++){ try{ var els=document.querySelectorAll(STATIC[i]);
    for(var j=0;j<els.length;j++)hide(els[j]); }catch(e){} } }
  function ytFallback(){ for(var i=0;i<STATIC_YT.length;i++){ try{ var els=document.querySelectorAll(STATIC_YT[i]);
    for(var j=0;j<els.length;j++)hide(els[j]); }catch(e){} } }
  var sheeted=false;
  function onYouTube(){ return /(^|\.)youtube(-nocookie)?\.com$/.test(location.hostname); }
  function toSheet(){
    var S=window.__abStyle;
    if(!S || !S.hide) return false;
    return S.hide(onYouTube() ? STATIC.concat(STATIC_YT) : STATIC);
  }
  function run(){ try{
    if(!sheeted){ sheeted=toSheet(); }
    facebook();
    youtube();
    if(!sheeted){ genericFallback(); if(onYouTube()) ytFallback(); }
  }catch(e){} }
  if(window.__abObs) window.__abObs(run);
  else { run(); try{ new MutationObserver(run).observe(document.documentElement||document.body,
                                                       {childList:true,subtree:true}); }catch(e){} }
})();
""";

    public const char Sep = (char)0x1f;

    public const string RawJsName = "__js";

    private const string SourceName = "mwpage.js";

    private static readonly string LibraryReady =
        Library.Replace("__AB_IMA__", AdRedirects.GoogleIma).Replace("__MW_SOURCE__", SourceName);

    public static string BuildInjection(IReadOnlyList<string> hostScriptlets)
        => BuildInjection(hostScriptlets, Array.Empty<string>());

    private const string MediaWatch ="""
(function(){
  if(window.__abMedia) return; window.__abMedia=1;
  try{
    var ZGLOSZONO=false;
    var GATE=/(^|[^a-z])(ads?|advert|preroll|midroll|vast|vpaid|ima)([^a-z]|$)/i;
    function host(u){ try{ return new URL(u, location.href).hostname; }catch(e){ return ''; } }
    function bramka(el){
      try{
        var r=document.querySelectorAll('iframe[src*="imasdk.googleapis.com"],iframe[src*="/vast"],iframe[title="Advertisement"]');
        if(r.length) return 'sdk:'+(host(r[0].getAttribute('src')||'')||'iframe');
        var p=el;
        for(var i=0;i<6&&p;i++,p=p.parentElement){
          var id=(p.id||'')+' '+((typeof p.className==='string')?p.className:'');
          if(GATE.test(id) && p.querySelector('video,audio')) return 'kontener:'+id.trim().slice(0,60);
        }
      }catch(e){}
      return '';
    }
    function opis(el){
      var e=el.error||{};
      return { tag:el.tagName, err:(e.code||0), ready:el.readyState, net:el.networkState,
               paused:!!el.paused, t:+(el.currentTime||0), zrodlo:host(el.currentSrc||el.src||'') };
    }
    function zepsuty(el, odKiedy){
      try{
        if(el.error && (el.error.code===2||el.error.code===3||el.error.code===4)) return 'blad'+el.error.code;
        if(el.networkState===3 && el.readyState===0) return 'brak-zrodla';
        if(!el.paused && el.currentTime<0.05 && Date.now()-odKiedy>8000) return 'stoi';
        if(el.__abProbowano && el.paused && el.readyState===0 && Date.now()-odKiedy>8000) return 'nie-ruszyl';
      }catch(e){}
      return '';
    }
    var start={};
    function pilnuj(el){
      if(el.__abPilnowany) return; el.__abPilnowany=1;
      var id=Math.random();
      el.__abId=id; start[id]=Date.now();
      try{ el.addEventListener('play',function(){ el.__abProbowano=1; start[id]=Date.now(); },true); }catch(e){}
      try{ el.addEventListener('error',function(){ sprawdz(el); },true); }catch(e){}
    }
    function sprawdz(el){
      if(ZGLOSZONO) return;
      if(!el.__abProbowano) return;
      var powod=zepsuty(el, start[el.__abId]||Date.now());
      if(!powod) return;
      ZGLOSZONO=true;
      var d=opis(el), g=bramka(el);
      try{ if(sessionStorage.getItem('__abMediaZgl')) return; sessionStorage.setItem('__abMediaZgl','1'); }catch(e){}
      var u='https://report.adblocker.invalid/media?host='+encodeURIComponent(location.hostname)+
            '&page='+encodeURIComponent(location.href.slice(0,300))+
            '&powod='+encodeURIComponent(powod)+
            '&tag='+encodeURIComponent(d.tag)+'&err='+d.err+'&ready='+d.ready+'&net='+d.net+
            '&zrodlo='+encodeURIComponent(d.zrodlo)+
            '&bramka='+encodeURIComponent(g);
      try{ (new Image()).src=u; }catch(e){}
    }
    function omiot(){
      try{
        var m=document.querySelectorAll('video,audio');
        for(var i=0;i<m.length&&i<40;i++){ pilnuj(m[i]); sprawdz(m[i]); }
      }catch(e){}
    }
    omiot();
    var n=0, tm=setInterval(function(){ if(++n>20||ZGLOSZONO) clearInterval(tm); omiot(); }, 2000);
    if(window.__abObs) window.__abObs(omiot);
    else { try{ new MutationObserver(function(){ omiot(); })
                  .observe(document.documentElement,{subtree:true,childList:true}); }catch(e){} }
  }catch(e){}
})();
""";

    public const string OpenTag =
        "<script>try{document.currentScript.remove();}catch(e){}";

    public static string BuildInjection(IReadOnlyList<string> hostScriptlets,
                                        IReadOnlyList<string> proceduralSelectors)
    {
        var sb = new StringBuilder(LibraryReady.Length + Generic.Length + MediaWatch.Length + 256);
        sb.Append(OpenTag);

        sb.Append("try{window.__adblockerActive=").Append(hostScriptlets.Count)
          .Append(";console.log('[Malward.NetworkScanner.AdBlock] active, scriptlets: ").Append(hostScriptlets.Count).Append("');}catch(e){}");
        sb.Append(LibraryReady);
        sb.Append(Generic);
        sb.Append(MediaWatch);
        foreach (var spec in hostScriptlets)
        {
            var parts = spec.Split(Sep);
            if (parts.Length == 0 || parts[0].Length == 0) continue;
            if (parts[0] == RawJsName)
            {
                if (parts.Length < 2) continue;
                sb.Append("try{").Append(parts[1].Replace("</script", "<\\/script")).Append("}catch(e){}");
                continue;
            }
            sb.Append("try{window.__abRun(").Append(JsStr(parts[0])).Append(",[");
            for (int i = 1; i < parts.Length; i++) { if (i > 1) sb.Append(','); sb.Append(JsStr(parts[i])); }
            sb.Append("]);}catch(e){}");
        }
        if (proceduralSelectors.Count > 0)
        {
            sb.Append(AdProcedural.Engine);
            sb.Append("try{window.__abProc([");
            for (int i = 0; i < proceduralSelectors.Count; i++)
            {
                if (i > 0) sb.Append(',');
                sb.Append(JsStr(proceduralSelectors[i]));
            }
            sb.Append("]);}catch(e){}");
        }
        sb.Append("\n//# sourceURL=").Append(SourceName).Append("\n</script>");
        return sb.ToString();
    }

    private static readonly Lazy<HashSet<string>> SupportedNames = new(() =>
    {
        var names = new HashSet<string>(StringComparer.Ordinal);

        int i = Library.IndexOf("var reg={", StringComparison.Ordinal);
        if (i < 0) return names;
        int openBrace = Library.IndexOf('{', i);
        int depth = 0, end = -1;
        for (int p = openBrace; p < Library.Length; p++)
        {
            if (Library[p] == '{') depth++;
            else if (Library[p] == '}' && --depth == 0) { end = p; break; }
        }
        if (end < 0) return names;
        foreach (System.Text.RegularExpressions.Match m in
                 System.Text.RegularExpressions.Regex.Matches(Library[openBrace..end], @"'([^']+)'\s*:"))
            names.Add(m.Groups[1].Value);
        return names;
    });

    internal static string PlainName(string name)
    {
        var n = name.EndsWith(".js", StringComparison.Ordinal) ? name[..^3] : name;
        if (n.StartsWith("ubo-", StringComparison.Ordinal)) return n[4..];
        if (n.StartsWith("abp-", StringComparison.Ordinal)) return n[4..];
        return n;
    }

    public static (int executed, List<string> skipped) Coverage(IReadOnlyList<string> specs)
    {
        var skipped = new List<string>();
        int ok = 0;
        foreach (var spec in specs)
        {
            var name = spec.Split(Sep)[0];
            if (name == RawJsName) { ok++; continue; }
            if (SupportedNames.Value.Contains(name) || SupportedNames.Value.Contains(PlainName(name))) ok++;
            else skipped.Add(name);
        }
        return (ok, skipped);
    }

    private static string JsStr(string s)
    {
        var sb = new StringBuilder(s.Length + 2);
        sb.Append('"');
        foreach (var c in s)
            switch (c)
            {
                case '"': sb.Append("\\\""); break;
                case '\\': sb.Append("\\\\"); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '<': sb.Append("\\u003c"); break;
                default: sb.Append(c); break;
            }
        sb.Append('"');
        return sb.ToString();
    }
}
