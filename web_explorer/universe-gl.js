/* WebGL 2. The sky and the decoration buffers are independent of the selectable catalogue. */
(function defineRenderer(root) {
  "use strict";
  const { FOCAL, random } = root.VestigeSpace;
  const quad = `#version 300 es
    out vec2 uv;
    void main(){
      uv = vec2((gl_VertexID << 1) & 2, gl_VertexID & 2) * 2.0 - 1.0;
      gl_Position = vec4(uv, 0., 1.);
    }`;

  // Evaluate the turbulent gas in direction space once, not on every camera move.
  const nebula = `#version 300 es
    precision highp float;
    uniform highp sampler3D noiseField;
    uniform int face;
    in vec2 uv;
    out vec4 color;
    float noise(vec3 p) { return textureLod(noiseField, p / 64., 0.).r - .5; }
    float fbm(vec3 p) {
      float s=0., w=1.;
      for(int i=0; i<7; ++i){
        s+=w*noise(p);
        p=p.yzx*2.08+vec3(23.,5.7,19.);
        w*=.55;
      }
      return s;
    }
    vec3 skyRay(){
      if(face==0) return vec3(1.,-uv.y,-uv.x);
      if(face==1) return vec3(-1.,-uv.y,uv.x);
      if(face==2) return vec3(uv.x,1.,uv.y);
      if(face==3) return vec3(uv.x,-1.,-uv.y);
      if(face==4) return vec3(uv.x,-uv.y,1.);
      return vec3(-uv.x,-uv.y,-1.);
    }
    void main(){
      vec3 d=normalize(skyRay());
      vec3 p=d*5.+vec3(8.7,3.,11.);
      float flow=fbm(p);
      float clouds=fbm(p*2.35+flow*1.6);
      float filament=fbm(p*9.1+clouds*2.);
      float plane=dot(d,vec3(-.41,1.,-.235))+.14*flow+.044*clouds;
      float lane=abs(plane+.052*flow+.026*filament);
      float fog=exp(-abs(plane)*6.2);
      float arc=exp(-lane*22.);
      float gaps=smoothstep(.002,.052,abs(plane-.038*clouds-.038));
      float mass=max(.05, .74+1.14*clouds+.52*filament+.38*flow);
      float light=(.52*fog+.94*arc)*mass*(.31+.69*gaps);
      float warm=smoothstep(-.34,.55,d.x+flow*.46);
      vec3 tint=mix(vec3(.079,.142,.245),vec3(.173,.105,.27),warm);
      vec3 sky=vec3(.017,.024,.056)+vec3(.015,.02,.049)*fog;
      sky+=tint*light+vec3(.035,.048,.083)*fog*max(.0,flow+.5);
      sky+=vec3(.11,.06,.025)*pow(max(.0,clouds+.44),4.)*arc;
      color=vec4(1.-exp(-sky),1.);
    }`;
  const background = `#version 300 es
    precision highp float;
    uniform samplerCube sky;
    uniform mat3 axes;
    uniform vec2 lens;
    uniform float shiftY;
    in vec2 uv;
    out vec4 color;
    void main(){
      vec3 ray = axes*vec3((uv-vec2(0.,shiftY))/lens,1.);
      vec3 gas=texture(sky,ray).rgb;
      float grain=fract(52.982*fract(dot(gl_FragCoord.xy,vec2(.06711,.005837))));
      color=vec4(gas*(1.-.26*smoothstep(.26,1.45,length(uv)))+(grain-.5)*.009,1.);
    }`;

  const vertex = `#version 300 es
    precision highp float;
    uniform mat3 axes;
    uniform vec3 eye;
    uniform vec2 lens;
    uniform float shiftY;
    uniform float dpr;
    uniform highp int layer;
    uniform int selected;
    uniform int hovered;
    uniform float density;
    uniform float arrival;
    uniform float spark;
    layout(location=0) in vec3 position;
    layout(location=1) in vec4 params;
    out vec3 tint;
    out float intensity;
    flat out float emphasis;
    void main(){
      vec3 v=transpose(axes)*(position-eye);
      float z=max(.08,v.z);
      gl_Position=vec4(v.xy*lens,1.000032*v.z-.160003,v.z);
      gl_Position.y+=v.z*shiftY;
      emphasis=0.;
      if(layer==0) {
        float bright=params.y;
        gl_PointSize=max(1.,dpr*params.x*clamp(640./z,.6,2.));
        tint=mix(vec3(.59,.73,1.),vec3(1.,.86,.74),params.z);
        intensity=bright*smoothstep(.9,8.,v.z);
      } else if(layer==5) {
        gl_PointSize=dpr*29.;
        tint=vec3(.65,.75,1.);
        intensity=params.x;
      } else if(layer==1) {
        emphasis=(gl_VertexID==selected || gl_VertexID==hovered) ? 1. : 0.;
        float size=params.x;
        float weight=clamp(sqrt(78./z),.58,3.2);
        // A close-up of a dense capsule can contain thousands of stars.
        // Limit the halo footprint even at close range, keeping hits legible.
        float nearLod=mix(.36,1.,smoothstep(.32,1.,density));
        float lod=mix(nearLod,density,smoothstep(5.,58.,z));
        float pixels=(25.+10.*params.z)*weight*size*lod;
        gl_PointSize=dpr*clamp(max(pixels,emphasis*48.),6.,140.);
        vec3 ice=mix(vec3(.51,.78,1.),vec3(.82,.63,1.),params.y);
        tint=mix(ice,vec3(1.,.764,.407),params.z);
        float muted=selected>=0 && emphasis<.5 ? .57 : 1.;
        float exposure=mix(.47,1.,smoothstep(.27,1.,lod));
        intensity=(.89+.63*size)*muted*max(exposure,emphasis)*smoothstep(.08,.24,v.z);
        float delay=.08+.53*fract(size*71.3+params.y*124.);
        intensity*=smoothstep(delay,delay+.31,arrival);
        if(params.w>.5) intensity*=smoothstep(.0,.65,spark)*(1.+.2*sin(3.14159265*spark));
      } else {
        tint=vec3(.68,.68,1.);
        intensity=params.x;
        gl_PointSize=1.;
      }
    }`;
  const light = `#version 300 es
    precision highp float;
    uniform highp int layer;
    in vec3 tint;
    in float intensity;
    flat in float emphasis;
    out vec4 color;
    void main(){
      if(layer==2){ color=vec4(tint*intensity,1.);return; }
      vec2 p=(gl_PointCoord-.5)*2.;
      float r=dot(p,p);
      if(r>1.) discard;
      if(layer==5){
        float rim=1.-smoothstep(.0,.11,abs(sqrt(r)-.7));
        color=vec4(tint*intensity*(.85*rim+.22*exp(-5.*r)),1.);
        return;
      }
      if(layer==0) {
        color=vec4(tint*intensity*exp(-3.4*r),1.);
        return;
      }
      float core=exp(-110.*r);
      float halo=.34*exp(-24.*r)+.105*exp(-5.6*r);
      float rays=.18*exp(-min(abs(p.x),abs(p.y))*69.)*exp(-5.*r);
      float ring=emphasis*.48*(1.-smoothstep(.006,.034,abs(sqrt(r)-.69)));
      color=vec4((tint*(.8*core+halo+rays)+core*.18)*intensity+ring*tint,1.);
    }`;

  function dust() {
    const rng = random("vestige-far-field");
    const dust = new Float32Array(48000 * 6);
    for (let i = 0; i < dust.length; i += 6) {
      const a = rng() * Math.PI * 2;
      let h = rng() * 2 - 1, r = Math.sqrt(1 - h*h);
      let x = Math.cos(a)*r, z = Math.sin(a)*r;
      if (i % 18 === 0) {
        h = 0.41*x + 0.235*z + (rng()+rng()-1)*.27;
        r = Math.hypot(x, h, z);
        x /= r; h /= r; z /= r;
      }
      const distance = 420 + rng()*540;
      const power = rng() ** 5;
      dust[i] = x*distance; dust[i+1] = h*distance; dust[i+2] = z*distance;
      dust[i+3] = .96 + power*2.5;
      dust[i+4] = .22 + power*.68;
      dust[i+5] = rng() ** 2;
    }
    return dust;
  }

  function buildProgram(gl, sourceV, sourceF) {
    const program = gl.createProgram();
    try {
      for (const [type, source] of [[gl.VERTEX_SHADER, sourceV], [gl.FRAGMENT_SHADER, sourceF]]) {
        const shader = gl.createShader(type);
        gl.shaderSource(shader, source);
        gl.compileShader(shader);
        const issue = gl.getShaderInfoLog(shader);
        if (gl.getShaderParameter(shader, gl.COMPILE_STATUS)) gl.attachShader(program, shader);
        else {
          gl.deleteShader(shader);
          throw new Error(issue || "星空着色器编译失败");
        }
        gl.deleteShader(shader);
      }
      gl.linkProgram(program);
      if (!gl.getProgramParameter(program, gl.LINK_STATUS)) throw new Error(gl.getProgramInfoLog(program));
    } catch (err) {
      gl.deleteProgram(program);
      throw err;
    }
    const names = new Map();
    return {
      use() { gl.useProgram(program); },
      at(name) {
        if (!names.has(name)) names.set(name, gl.getUniformLocation(program, name));
        return names.get(name);
      },
      dispose() { gl.deleteProgram(program); },
    };
  }

  function paintSky(gl, cube, size) {
    const shader = buildProgram(gl, quad, nebula);
    const field = gl.createTexture(), fb = gl.createFramebuffer();
    try {
      const rng = random("interstellar");
      const data = Uint8Array.from({length: 64 ** 3}, () => rng() * 256);
      gl.bindTexture(gl.TEXTURE_3D, field);
      gl.texImage3D(gl.TEXTURE_3D, 0, gl.R8, 64,64,64, 0, gl.RED, gl.UNSIGNED_BYTE, data);
      gl.texParameteri(gl.TEXTURE_3D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
      gl.bindTexture(gl.TEXTURE_CUBE_MAP, cube);
      gl.texStorage2D(gl.TEXTURE_CUBE_MAP, 1, gl.RGBA8, size, size);
      gl.texParameteri(gl.TEXTURE_CUBE_MAP, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
      gl.bindFramebuffer(gl.FRAMEBUFFER, fb);
      shader.use();
      gl.disable(gl.BLEND);
      gl.viewport(0, 0, size, size);
      for (let i = 0; i < 6; i++) {
        gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0,
          gl.TEXTURE_CUBE_MAP_POSITIVE_X + i, cube, 0);
        if (gl.checkFramebufferStatus(gl.FRAMEBUFFER) !== gl.FRAMEBUFFER_COMPLETE) {
          throw new Error("星云纹理不可用");
        }
        gl.uniform1i(shader.at("face"), i);
        gl.drawArrays(gl.TRIANGLES, 0, 3);
      }
    } finally {
      gl.bindFramebuffer(gl.FRAMEBUFFER, null);
      gl.deleteTexture(field);
      gl.deleteFramebuffer(fb);
      shader.dispose();
    }
  }

  function create(canvas) {
    const gl = canvas.getContext("webgl2", { alpha:false, antialias:false, depth:false, stencil:false });
    if (!gl || gl.isContextLost()) throw new Error("当前浏览器无法使用 WebGL 2");
    const sky = gl.createTexture();
    const buffers = [];
    let dome, stars;
    function dispose() {
      for (const buffer of buffers) if (buffer) gl.deleteBuffer(buffer);
      gl.deleteTexture(sky);
      gl.useProgram(null);
      dome?.dispose();
      stars?.dispose();
    }
    function upload(index, array) {
      const buffer = buffers[index] || (buffers[index] = gl.createBuffer());
      gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
      gl.bufferData(gl.ARRAY_BUFFER, array, gl.STATIC_DRAW);
    }
    let dustCount = 0, count = 0, edgeCount = 0;
    try {
      dome = buildProgram(gl, quad, background);
      stars = buildProgram(gl, vertex, light);
      paintSky(gl, sky, gl.getParameter(gl.MAX_CUBE_MAP_TEXTURE_SIZE) >= 768 ? 768 : 512);
      const particles = dust();
      dustCount = particles.length / 6;
      upload(0, particles);
    } catch (err) {
      dispose();
      throw err;
    }

    function catalogue(scene, previous) {
      const data = new Float32Array(scene.points.length * 7);
      for (const item of scene.points) {
        const i = item.index * 7;
        data.set(item.position, i);
        data[i + 3] = item.size;
        data[i + 4] = item.tint;
        data[i + 5] = item.immune ? 1 : 0;
        data[i + 6] = previous && !previous.byId.has(item.id) ? 1 : 0;
      }
      count = scene.points.length;
      upload(1, data);
      edgeCount = 0;
    }

    function relationships(scene, edges, focus) {
      const data = [];
      for (const [a, b] of edges) {
        const from = scene.byId.get(a), to = scene.byId.get(b);
        if (!from || !to || from === to) continue;
        const strength = !focus ? .18 : a === focus || b === focus ? .52 : .06;
        data.push(...from.position, strength, 0, 0, ...to.position, strength, 0, 0);
      }
      edgeCount = data.length / 6;
      upload(2, new Float32Array(data));
    }

    function batch(index, vertices, layer = index) {
      if (!vertices) return;
      gl.uniform1i(stars.at("layer"), layer);
      gl.bindBuffer(gl.ARRAY_BUFFER, buffers[index]);
      for (let i = 0; i < 2; i++) {
        gl.enableVertexAttribArray(i);
        gl.vertexAttribPointer(i, index===1 && i===1 ? 4 : 3, gl.FLOAT, false, index===1 ? 28 : 24, 12*i);
      }
      gl.drawArrays(layer === 2 ? gl.LINES : gl.POINTS, 0, vertices);
    }
    function draw(view, dpr, selected, hovered, lights, dustFraction = 1) {
      const {width:w, height:h} = canvas;
      const axes = [...view.right, ...view.up, ...view.forward];
      function camera(program) {
        program.use();
        gl.uniformMatrix3fv(program.at("axes"), false, axes);
        const focal = FOCAL * view.lensScale;
        gl.uniform2f(program.at("lens"), focal*h/w, focal);
        gl.uniform1f(program.at("shiftY"),view.shiftY);
      }
      gl.viewport(0, 0, w, h);
      gl.disable(gl.BLEND);
      camera(dome);
      gl.bindTexture(gl.TEXTURE_CUBE_MAP, sky);
      gl.drawArrays(gl.TRIANGLES, 0, 3);
      gl.enable(gl.BLEND);
      gl.blendFunc(gl.ONE, gl.ONE);
      camera(stars);
      gl.uniform1f(stars.at("dpr"), dpr);
      gl.uniform1f(stars.at("arrival"),lights.arrival);
      gl.uniform1f(stars.at("spark"),lights.spark);
      gl.uniform1f(stars.at("density"), Math.min(1.68, Math.max(.32, 22/Math.sqrt(count || 1))));
      gl.uniform1i(stars.at("selected"), selected);
      gl.uniform1i(stars.at("hovered"), hovered);
      // Far dust follows rotation with only slight parallax from translation.
      gl.uniform3f(stars.at("eye"), view.eye[0]*.05, view.eye[1]*.05, view.eye[2]*.05);
      batch(0, Math.floor(dustCount*dustFraction));
      gl.uniform3fv(stars.at("eye"), view.eye);
      batch(2, edgeCount);
      // Screen blending bounds the accumulated radiance in overlapping cores.
      gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_COLOR);
      batch(1, count);
      batch(2, edgeCount, 5);
    }
    return { catalogue, relationships, draw, dispose };
  }
  root.VestigeGL = { create };
})(window);
