// Decorative only. Django and HTMX own progress, results and error messages.
(() => {
  'use strict';
  const reduced = matchMedia('(prefers-reduced-motion: reduce)');
  const { sin, cos, PI, exp, min, max, floor } = Math;
  const gold = '#e5a93c';
  const clamp = n => max(0, min(1, n));

  function satin({g,w,h,t,x,y,pulse}) {
    const sweep=(t-pulse)*.5-.25;
    // All threads share the same cursor displacement and scan ripple.
    const offsets=[];
    for(let i=0;i<=170;i++){
      const u=i/170;
      offsets.push(.56+.1*cos(u*9-t*.2)
        +.19*(y/h-.5)*exp(-14*(u-x/w)**2)
        -.08*exp(-280*(u-sweep)**2));
    }
    g.lineWidth=.8;
    for(let j=0;j<125;j++){
      const v=j/124;
      g.beginPath();
      for(let i=0;i<=170;i++){
        const u=i/170;
        const height=offsets[i]+.29*sin(u*6.8+t*.42+v*2.2)+.32*(v-.5);
        g.lineTo(u*w,height*h);
      }
      const ink=g.createLinearGradient(0,0,w,h*.2);
      ink.addColorStop(0,'#705134');
      ink.addColorStop(.48+.33*sin(t*.32+v),'#ffda94');
      ink.addColorStop(1,'#aa6927');
      g.globalAlpha=.14+.48*(.5+.5*sin(v*14+t*.52))**5;
      g.strokeStyle=ink;
      g.stroke();
    }
  }

  // Tall, high-density heroes make 125 overlapping gradient strokes expensive.
  // Draw the same 171 samples per thread as instanced, antialiased strips.
  function satinGPU(canvas,redraw) {
    const surface=canvas.cloneNode(false);
    const gl=surface.getContext('webgl2',{antialias:false,depth:false,failIfMajorPerformanceCaveat:true});
    if(!gl)return null;
    const program=gl.createProgram();
    if(!program)return null;
    function shader(type,source){
      const part=gl.createShader(type);
      if(!part)return;
      gl.shaderSource(part,source);
      gl.compileShader(part);
      gl.attachShader(program,part);
      gl.deleteShader(part);
    }
    shader(gl.VERTEX_SHADER,`#version 300 es
      uniform vec2 size, cursor;
      uniform float t, sweep, ratio;
      out float edge, gradient;
      flat out float stopAt, opacity;
      float square(float x){return x*x;}
      vec2 point(float u,float v){
        float y=.56+.1*cos(u*9.-t*.2)
          +.19*(cursor.y-.5)*exp(-14.*square(u-cursor.x))
          -.08*exp(-280.*square(u-sweep))
          +.29*sin(u*6.8+t*.42+v*2.2)+.32*(v-.5);
        return vec2(u,y)*size;
      }
      void main(){
        float u=float(gl_VertexID/2)/170., v=float(gl_InstanceID)/124.;
        vec2 p=point(u,v);
        vec2 tangent=normalize(point(u+1./170.,v)-point(u-1./170.,v));
        edge=(gl_VertexID%2==0 ? -1. : 1.)*(.4*ratio+.5);
        p+=vec2(-tangent.y,tangent.x)*edge/ratio;
        vec2 axis=size*vec2(1.,.2);
        gradient=clamp(dot(p,axis)/dot(axis,axis),0.,1.);
        stopAt=.48+.33*sin(t*.32+v);
        opacity=.14+.48*pow(.5+.5*sin(v*14.+t*.52),5.);
        gl_Position=vec4((p/size*2.-1.)*vec2(1.,-1.),0.,1.);
      }`);
    shader(gl.FRAGMENT_SHADER,`#version 300 es
      precision highp float;
      uniform float ratio;
      in float edge, gradient;
      flat in float stopAt, opacity;
      out vec4 color;
      void main(){
        vec3 gold=vec3(255,218,148);
        vec3 ink=gradient<stopAt ? mix(vec3(112,81,52),gold,gradient/stopAt)
          : mix(gold,vec3(170,105,39),(gradient-stopAt)/(1.-stopAt));
        float alpha=opacity*clamp(.4*ratio+.5-abs(edge),0.,1.);
        color=vec4(ink/255.*alpha,alpha);
      }`);
    gl.linkProgram(program);
    if(!gl.getProgramParameter(program,gl.LINK_STATUS)){
      gl.deleteProgram(program);
      return null;
    }
    gl.useProgram(program);
    gl.enable(gl.BLEND);
    gl.blendFunc(gl.ONE,gl.ONE_MINUS_SRC_ALPHA);
    const [size,cursor,time,sweep,ratio]=['size','cursor','t','sweep','ratio'].map(
      key=>gl.getUniformLocation(program,key));
    // Keep the original canvas as the layout anchor and 2D fallback.
    surface.setAttribute('aria-hidden','true');
    canvas.after(surface);
    surface.addEventListener('webglcontextlost',()=>{
      surface.remove();
      redraw();
    });
    return ({w,h,t,x,y,pulse})=>{
      if(!surface.isConnected || gl.isContextLost())return false;
      if(surface.width!==canvas.width || surface.height!==canvas.height){
        surface.width=canvas.width; surface.height=canvas.height;
        gl.viewport(0,0,surface.width,surface.height);
      }
      gl.uniform2f(size,w,h);
      gl.uniform2f(cursor,x/w,y/h);
      gl.uniform1f(time,t);
      gl.uniform1f(sweep,(t-pulse)*.5-.25);
      gl.uniform1f(ratio,surface.width/w);
      gl.clear(gl.COLOR_BUFFER_BIT);
      gl.drawArraysInstanced(gl.TRIANGLE_STRIP,0,342,125);
      return true;
    };
  }

  function weave({g,w,h,t,x,y}){
    const columns=min(220,Math.ceil(w/5));
    for(let j=-6;j<35;j++){
      for(let i=0;i<columns;i++){
        const u=i/columns, v=j/30, a=7*u+2*v+t*.43;
        const px=u*w, py=h*(v+.24*sin(a)+.1*cos(12*u-4*v-t*.32));
        const light=(.5+.5*cos(a*2+v))**5;
        const dip=exp(-((px-x)**2+(py-y)**2)/8000);
        g.fillStyle=light>.5?'#f2c579':'#bd9153';
        g.globalAlpha=.17+.56*light;
        g.fillRect(px,py-16*dip,1+light,1+light);
      }
    }
  }

  function glass({g,w,h,t,x,y,canvas}){
    const step=max(15,w/38);
    const focus=canvas.closest('section')?.matches(':focus-within');
    g.transform(1,0,-.14,1,h*.07,0);
    for(let px=-h*.1;px<w+h*.1;px+=step){
      const u=px/w, center=h*(.5+.29*sin(u*5.5+t*.58)+.12*cos(u*8-t*.43))+.23*(y-h/2);
      for(let n=0;n<step;n+=2){
        const f=n/step, mid=center+(f*f-.35)*(52+20*sin(u*12+t*.55));
        const length=80+145*f;
        const beam=g.createLinearGradient(0,mid-length,0,mid+length);
        beam.addColorStop(0,'#d8861000'); beam.addColorStop(.46,'#ce791299');
        beam.addColorStop(.5,'#ffedbc'); beam.addColorStop(.53,'#ffa72b99'); beam.addColorStop(1,'#bd751200');
        g.globalAlpha=clamp((.17+.8*f*f)*(.53+.28*cos(u*8+t*.65)+.32*exp(-30*(u-x/w)**2)+(focus?.22:0)));
        g.fillStyle=beam; g.fillRect(px+n,mid-length,2.1,length*2);
      }
    }
  }

  function layers({g,w,h,t,markersSince}){
    g.translate(w/2,h/2);
    const scale=min(w/440,h/344);
    g.scale(scale,scale);
    const z=-90*cos(t*1.1);
    function diamond(x,y,r,color,edge){
      g.beginPath(); g.moveTo(x-r,y); g.lineTo(x,y-r*.42);
      g.lineTo(x+r,y); g.lineTo(x,y+r*.42); g.closePath();
      g.fillStyle=color; g.fill(); g.strokeStyle=edge; g.stroke();
    }
    function plane(){
      g.shadowColor=gold; g.shadowBlur=14;
      diamond(0,z,204,'#ffbf483b','#ffce74');
      g.shadowBlur=0;
    }
    let drawn=false;
    for(let k=3;k>=0;k--){
      const y=(k-1.5)*49+3*sin(t*1.3+k*.6);
      if(!drawn && z>=y){ plane(); drawn=true; }
      diamond(0,y,194,'#141510e0','#514831');
      for(let a=0;a<8;a++)for(let b=0;b<8;b++){
        if((a+b)%2)continue;
        const lit=Math.abs(y-z)<7;
        diamond((a-b)*24,y+(a+b-7)*10.08,18,
          lit?'#ffda88':y<z?'#85612d':'#34352e',y<z?'#c69854':'#626154');
      }
    }
    if(!drawn)plane();

    // Illustrative positions only. The server supplies the count after extraction.
    const count=Number(document.getElementById('vs-scan-status-body')?.dataset.preliminary || 0);
    const pins=[[-96,-35],[96,-10],[0,-67],[-48,19],[48,57],[0,94]];
    pins.slice(0,count).forEach(([x,y],i)=>{
      const p=reduced.matches?1:clamp((t-markersSince-i*.18)*4);
      if(!p)return;
      g.strokeStyle='#ff9273'; g.fillStyle='#ff9273'; g.lineWidth=1.6;
      g.beginPath(); g.moveTo(x,y); g.lineTo(x,y-26*p); g.stroke();
      g.beginPath(); g.arc(x,y-26*p,4*p,0,2*PI); g.fill();
      g.beginPath(); g.arc(x,y-26*p,9+sin(t*4),0,2*PI); g.stroke();
    });
  }

  function ring(svg){
    const bars=[...svg.parentElement.querySelectorAll('rect[data-count]')]
      .filter(bar=>Number(bar.dataset.count)>0);
    const total=bars.reduce((sum,bar)=>sum+Number(bar.dataset.count),0);
    const label=svg.querySelector('text'), track=svg.querySelector('circle');
    if(!total || !Number.isFinite(total) || !label || !track)return;
    label.textContent=total;
    let angle=-90;
    for(const bar of bars){
      const arc=track.cloneNode();
      const span=360*Number(bar.dataset.count)/total;
      const size=span-(bars.length>1?min(3,span*.2):0);
      arc.setAttribute('pathLength','360');
      arc.setAttribute('transform','rotate('+angle+' 55 55)');
      arc.setAttribute('stroke',bar.getAttribute('fill'));
      arc.setAttribute('stroke-dasharray',size+' 360');
      svg.append(arc);
      angle+=span;
    }
    svg.removeAttribute('hidden');
    if(!reduced.matches && window.IntersectionObserver && track.animate)new IntersectionObserver(([entry],observer)=>{
      if(!entry.isIntersecting)return;
      observer.disconnect();
      if(!reduced.matches)svg.querySelectorAll('[stroke-dasharray]').forEach(arc=>{
        arc.animate([{strokeDasharray:'0 360'},{strokeDasharray:arc.getAttribute('stroke-dasharray')}],
          {duration:950,easing:'ease-out'});
      });
    }).observe(svg);
  }

  function flaps({g,w,h,t,word,timer}){
    g.scale(w/400,h/80);
    const letters='ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    for(let i=0;i<8;i++){
      const age=t-timer-i*.055;
      const waiting=word==='CHECKING' && !reduced.matches;
      const phase=waiting ? min(3,(max(0,age)%1.8)*5) : clamp(age/.5)*3;
      const current=floor(phase), f=phase-current;
      const letter=n=>n>=3?word[i]:letters[(n*7+i*11)%26];
      g.save(); g.translate(25+i*50,40);
      function half(char,top,scale=1){
        g.save(); g.scale(1,scale); g.beginPath(); g.rect(-23,top?-31:1,46,30); g.clip();
        g.fillStyle=top?'#37372f':'#252620'; g.fillRect(-23,-31,46,62);
        g.fillStyle=word==='VERIFIED'?'#96d9af':word==='CHECKING'?gold:'#f89a79';
        g.font='bold 34px monospace'; g.textAlign='center'; g.fillText(char,0,12); g.restore();
      }
      half(letter(current+1),true); half(letter(current),false);
      if(f<.5)half(letter(current),true,cos(f*PI));
      else half(letter(current+1),false,-cos(f*PI));
      g.restore();
    }
  }

  // A wireframe browser with an inspection line. Only the server advances the milestones.
  function web({g,w,h,t}){
    const ticks=[...document.querySelectorAll('#vs-scan-status-body li[data-state]')];
    g.translate(w/2,h/2);
    const scale=min(w/410,h/204);
    g.scale(scale,scale);
    g.strokeStyle='#827356'; g.lineWidth=1.3;
    g.beginPath(); g.roundRect(-143,-91,286,147,10); g.stroke();
    g.fillStyle='#e7b858';
    for(let x=-127;x<-100;x+=10){
      g.beginPath(); g.arc(x,-78,2,0,2*PI); g.fill();
    }
    g.fillStyle='#e7b85830'; g.fillRect(-90,-81,211,6);
    g.fillStyle='#e7b85818'; g.fillRect(-129,-55,76,96);
    for(let i=0;i<7;i++){
      g.fillStyle=i===0?'#e7b85896':'#e7b85838';
      g.fillRect(-38,-53+i*14,[93,147,125,158,79,132,113][i],5);
    }
    const y=-11-54*cos(t*1.55);
    const light=g.createLinearGradient(0,y-28,0,y+28);
    light.addColorStop(0,'#ffbf4400'); light.addColorStop(.5,'#ffbf4444'); light.addColorStop(1,'#ffbf4400');
    g.fillStyle=light; g.fillRect(-142,y-28,284,56);
    g.fillStyle='#ffce78'; g.shadowColor=gold; g.shadowBlur=12;
    g.fillRect(-154,y,308,1.6); g.shadowBlur=0;
    ticks.forEach((tick,i)=>{
      const active=tick.dataset.state==='active';
      g.fillStyle=active?gold:tick.dataset.state==='done'?'#64d7ad':'#454438';
      g.fillRect(-143+i*58,77,53,3);
    });
  }

  const renderers={satin,weave,glass,layers,flaps,web};
  function mount(canvas){
    const kind=canvas.dataset.motion;
    if(!Object.hasOwn(renderers,kind))return;
    const g=canvas.getContext('2d');
    const canDraw=g && window.ResizeObserver && window.IntersectionObserver;
    let gpu;
    const state={canvas,g,t:0,x:0,y:0,pulse:-5,timer:0,word:'CHECKING'};
    let visible=false,frame=0,last=0,tx=0,ty=0;
    function draw(){
      if(kind==='satin' && gpu===undefined && !reduced.matches &&
         devicePixelRatio>1 && state.h>state.w){
        gpu=satinGPU(canvas,()=>{gpu=null; start()});
        // The 2D fallback may already hold a frame after a resize.
        if(gpu)g.clearRect(0,0,state.w,state.h);
      }
      if(!gpu || !gpu(state)){
        g.clearRect(0,0,state.w,state.h);
        g.save(); renderers[kind](state); g.restore();
      }
      canvas.classList.add('is-painted');
    }
    function tick(now){
      frame=0;
      if(!visible || document.hidden || !state.w || canvas.hidden)return;
      if(reduced.matches || (kind==='flaps' && state.word!=='CHECKING' && state.t-state.timer>1)){
        if(reduced.matches && kind==='flaps')state.t=state.timer+2;
        draw(); return;
      }
      if(now-last>= (kind==='flaps'?16:33)){
        state.t+=min(.065,(now-last)/1000); last=now;
        state.x+=(tx-state.x)*.14; state.y+=(ty-state.y)*.14;
        draw();
      }
      start();
    }
    function start(){ if(canDraw && !frame)frame=requestAnimationFrame(tick); }
    if(kind==='layers' || kind==='web'){
      state.markersSince=0;
      let firstMarker, finishing=false;
      function syncProgress(){
        const body=document.getElementById('vs-scan-status-body');
        if(!body || finishing)return;
        if(body.dataset.preliminary && firstMarker===undefined){
          state.markersSince=state.t;
          firstMarker=performance.now();
        }
        if(body.dataset.complete){
          finishing=true;
          const panel=canvas.closest('#vs-scan-progress');
          const heading=panel?.querySelector('h2');
          const beam=panel?.querySelector('.vs-scan-beam');
          const badge=document.querySelector('[data-scan-badge]');
          if(heading)heading.textContent='Inspection complete';
          if(beam)beam.hidden=true;
          if(badge){
            badge.textContent='Completed';
            badge.classList.remove('vs-pill-low');
            badge.classList.add('vs-pill-verified');
          }
          const elapsed=performance.now()-(firstMarker ?? performance.now());
          setTimeout(()=>location.reload(), !canDraw || reduced.matches?0:max(0,3500-elapsed));
        }
        start();
      }
      syncProgress();
      document.addEventListener('htmx:afterSwap',syncProgress);
    }
    if(!canDraw)return;
    new ResizeObserver(()=>{
      const w=canvas.clientWidth,h=canvas.clientHeight;
      if(!w||!h)return;
      const ratio=min(devicePixelRatio,1.75);
      canvas.width=w*ratio; canvas.height=h*ratio; g.setTransform(ratio,0,0,ratio,0,0);
      state.w=w; state.h=h; state.x=tx=w*.5; state.y=ty=h*.5;
      start();
    }).observe(canvas);
    new IntersectionObserver(([entry])=>{visible=entry.isIntersecting;start()}).observe(canvas);
    document.addEventListener('visibilitychange',start);
    reduced.addEventListener('change',start);
    if(['weave','satin','glass'].includes(kind)){
      const area=canvas.closest('section');
      if(!area)return;
      area.addEventListener('pointermove',e=>{
        const r=canvas.getBoundingClientRect(); tx=e.clientX-r.left; ty=e.clientY-r.top;
      });
      area.addEventListener('pointerleave',()=>{tx=state.w/2;ty=state.h/2});
      area.addEventListener('submit',()=>{state.pulse=state.t});
    }
    if(kind==='flaps'){
      const result=document.getElementById('vs-verify-result');
      if(!result)return;
      let pending;
      function show(word){
        state.word=word; state.timer=state.t;
        canvas.hidden=false; start();
      }
      document.addEventListener('htmx:beforeRequest',({detail})=>{
        if(detail?.target!==result)return;
        pending=detail.xhr; result.replaceChildren(); show('CHECKING');
      });
      document.addEventListener('htmx:afterRequest',({detail})=>{
        if(!pending || detail?.xhr!==pending)return;
        pending=null;
        if(!detail.successful && !result.textContent.trim()){
          result.textContent='Verification could not finish. Please try again.';
        }
        show(detail.successful && result.querySelector('[data-verification]')?'VERIFIED':'RECHECK ');
      });
    }
  }
  // Observe only the initial cards. HTMX feedback updates show final values immediately.
  function resultCharts(row) {
    const trend = row.querySelector('.vs-trend-scroll');
    if (trend) trend.scrollLeft = trend.scrollWidth;
    if (reduced.matches || !window.IntersectionObserver || !row.animate) return;
    const observer = new IntersectionObserver(entries => {
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        const card = entry.target;
        observer.unobserve(card);
        if (reduced.matches) continue;
        const play = (el, frames, duration, delay = 0) =>
          el?.animate(frames, {duration, delay, easing: 'ease-in-out', fill: 'backwards'});
        const pointer = card.querySelector('.vs-draft-pointer');
        if (pointer) {
          const score = Number(pointer.dataset.score);
          const arc = card.querySelector('.vs-dial-arc');
          if (arc) play(arc, [{strokeDasharray:'0 100'}, {strokeDasharray:score+' 100'}], 3400);
          play(card.querySelector('.vs-draft-marks'), [{opacity:0},{opacity:1},{opacity:0}], 3400);
          play(pointer, [{transform:'rotate(0deg)'}, {transform:'rotate('+score*1.8+'deg)'}], 3400);
          play(pointer, [{opacity:0},{opacity:1},{opacity:0}], 3400);
          card.querySelectorAll('#vs-score-num span').forEach((digit,i) => {
            play(digit, [{opacity:0,transform:'scaleY(.02)'},{opacity:1,transform:'scaleY(1)'}], 1150, 1450+i*290);
          });
          play(card.querySelector('small'), [{opacity:0},{opacity:1}], 650, 2440);
        }
        card.querySelectorAll('tbody td').forEach((cell,i) => {
          const delay = 300 + Math.floor(i/5)*320 + (i%5)*160;
          play(cell, [{opacity:0,transform:'scale(.64)'},{opacity:1,transform:'scale(1)'}], 680, delay);
        });
        const columns = card.querySelectorAll('.vs-column');
        columns.forEach((column,i) => {
          const delay = 550 + i * min(550, 1650/columns.length);
          play(column.querySelector('.vs-column-fill'), [{transform:'scaleY(0)'},{transform:'scaleY(1)'}], 1850, delay);
          play(column.querySelector('text'), [{opacity:0},{opacity:1}], 360, delay+1500);
        });
      }
    }, {threshold:.12});
    row.querySelectorAll('.vs-result-card').forEach(card => observer.observe(card));
    reduced.addEventListener('change', () => {
      if (reduced.matches) {
        observer.disconnect();
        row.getAnimations({subtree:true}).forEach(animation => animation.finish());
      }
    });
  }
  document.querySelectorAll('#vs-result-charts').forEach(resultCharts);
  document.querySelectorAll('canvas[data-motion]').forEach(mount);
  document.querySelectorAll('#vs-severity-ring').forEach(ring);
})();
