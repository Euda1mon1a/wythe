import * as THREE from 'three';
import type { NormalizedTimelineItem } from './wytheCameraChoreography';

type Station = Pick<NormalizedTimelineItem, 'tier' | 'phaseKey' | 'title'>;
const tierColor = { truth: 0x78dac2, manipulate: 0x92b9f6, display: 0xb4a5ef };

/** One camera and one packet per run. A new observation retargets their current position. */
export function createChronicleTraceScene(canvas: HTMLCanvasElement, items: Station[], initial: number, overview = false) {
  const renderer = new THREE.WebGLRenderer({ canvas, alpha: true, antialias: true });
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
  const scene = new THREE.Scene();
  const camera = new THREE.OrthographicCamera(-5, 5, 2, -2, .1, 140);
  scene.add(new THREE.HemisphereLight(0xffffff, 0x476481, 1.9));
  const light = new THREE.DirectionalLight(0xffe4ba, 2);
  light.position.set(-4, 8, 5);
  scene.add(light);

  const block = new THREE.BoxGeometry(1.5, .3, 1.25);
  const markerGeometry = items.map(({tier}) => tier === 'truth'
    ? new THREE.CylinderGeometry(.42, .42, .38, 22)
    : tier === 'display' ? new THREE.BoxGeometry(.83, .56, .14) : new THREE.OctahedronGeometry(.48));
  const deck = new THREE.MeshStandardMaterial({ color: 0x20364c });
  const outline = new THREE.EdgesGeometry(block);
  const textures: THREE.Texture[] = [];
  const sprites: THREE.SpriteMaterial[] = [];
  const points = items.map((stage, i) => {
    const x = (i - (items.length - 1) / 2) * 2.65;
    const z = Math.sin(i * 1.25) * .62;
    const y = stage.tier === 'truth' ? -.16 : stage.tier === 'display' ? .42 : .12;
    const tint = tierColor[stage.tier ?? 'manipulate'];
    const group = new THREE.Group();
    group.position.set(x, y, z);
    group.add(new THREE.Mesh(block, deck));
    group.add(new THREE.LineSegments(outline, new THREE.LineBasicMaterial({ color:tint, transparent:true, opacity:.65 })));
    const node = new THREE.Mesh(markerGeometry[i], new THREE.MeshStandardMaterial({ color:tint, emissive:tint, emissiveIntensity:.18 }));
    node.position.y = .41;
    group.add(node);
    const label = document.createElement('canvas');
    label.width = 384; label.height = 64;
    const paint = label.getContext('2d');
    if (paint) {
      paint.font = '600 27px system-ui'; paint.textAlign = 'center'; paint.textBaseline = 'middle';
      paint.fillStyle = '#e5edf7';
      const title = stage.title.replace(/^\[\d+\.[^\]]+\]\s*/, '');
      paint.fillText(title.length > 23 ? title.slice(0, 22) + '…' : title, 192, 32, 360);
      const texture = new THREE.CanvasTexture(label);
      texture.colorSpace = THREE.SRGBColorSpace;
      texture.minFilter = THREE.LinearFilter;
      const material = new THREE.SpriteMaterial({map:texture, depthTest:false});
      const sprite = new THREE.Sprite(material);
      sprite.position.set(0, 1.17, 0); sprite.scale.set(2.65, .48, 1);
      textures.push(texture); sprites.push(material); group.add(sprite);
    }
    scene.add(group);
    return new THREE.Vector3(x, y + .52, z + .66);
  });
  const curve = points.length > 1 ? new THREE.CatmullRomCurve3(points) : null;
  if (curve) scene.add(new THREE.Mesh(
    new THREE.TubeGeometry(curve, 18 * (points.length - 1), .022, 6, false),
    new THREE.MeshBasicMaterial({ color:0xf5c880 }),
  ));
  const packet = new THREE.Mesh(new THREE.SphereGeometry(.12, 16, 10), new THREE.MeshBasicMaterial({ color:0xffedbd }));
  const halo = new THREE.Mesh(new THREE.SphereGeometry(.21, 12, 8), new THREE.MeshBasicMaterial({ color:0xffc468, transparent:true, opacity:.21, depthWrite:false }));
  packet.add(halo);
  scene.add(packet);
  const motion = window.matchMedia('(prefers-reduced-motion: reduce)');
  const look = new THREE.Vector3();
  const cameraOffset = new THREE.Vector3(2.2, 4.2, 6.8);
  let width = 1, height = 1, frame = 0, start = 0, from = initial, position = initial, goal = initial;
  function draw() {
    if (curve) curve.getPoint(position / (points.length - 1), packet.position);
    else packet.position.copy(points[0]);
    const aspect = width / height;
    const fitRoute = overview && width >= points.length * 105 && points.length <= 8;
    const routeWidth = (points.length - 1) * 2.65 + 3.7;
    const visible = fitRoute
      ? Math.max(5, routeWidth, aspect * 3.7)
      : Math.min(11, Math.max(4.8, Math.min(points.length * 2.5, width / 70)));
    camera.left = -visible / 2;
    camera.right = visible / 2;
    camera.top = visible / (2 * aspect);
    camera.bottom = -camera.top;
    const follow = fitRoute ? .05 : (points.length > 3 ? .94 : .45);
    look.set(packet.position.x * follow, .2, .15);
    camera.position.copy(look).add(cameraOffset);
    camera.lookAt(look);
    camera.updateProjectionMatrix();
    renderer.render(scene, camera);
  }
  function animate(now: number) {
    frame = 0;
    const duration = Math.min(1600, 620 + Math.abs(goal - from) * 100);
    const t = motion.matches ? 1 : Math.min(1, (now - start) / duration);
    position = from + (goal - from) * t * t * (3 - 2 * t);
    draw();
    if (t < 1) frame = requestAnimationFrame(animate);
  }
  function resize() {
    width = Math.max(1, canvas.clientWidth);
    height = Math.max(1, canvas.clientHeight);
    renderer.setSize(width, height, false);
    draw();
  }
  const observer = new ResizeObserver(resize);
  observer.observe(canvas);
  resize();
  function settle() {
    if (motion.matches) { cancelAnimationFrame(frame); frame = 0; position = goal; draw(); }
  }
  motion.addEventListener('change', settle);
  return {
    move(index: number) {
      if (index === goal) return;
      from = position; goal = index; start = performance.now();
      if (motion.matches) settle();
      else if (!frame) frame = requestAnimationFrame(animate);
    },
    dispose() {
      cancelAnimationFrame(frame);
      observer.disconnect();
      motion.removeEventListener('change', settle);
      const geometries = new Set<THREE.BufferGeometry>(), materials = new Set<THREE.Material>();
      scene.traverse(obj => {
        if (obj instanceof THREE.Mesh || obj instanceof THREE.LineSegments) {
          geometries.add(obj.geometry);
          for (const mat of Array.isArray(obj.material) ? obj.material : [obj.material]) materials.add(mat);
        }
      });
      geometries.forEach(g => g.dispose());
      materials.forEach(m => m.dispose());
      sprites.forEach(m => m.dispose());
      textures.forEach(t => t.dispose());
      renderer.dispose();
      renderer.forceContextLoss();
    },
  };
}
