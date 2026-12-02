import { useEffect, useRef } from 'react';
import L from 'leaflet';
import 'leaflet/dist/leaflet.css';

export type GeoPoint = { ip: string; failures: number; accepted: number; ll: [number, number]; country: string; city: string };

export function IpMap({ points, onPick }: { points: GeoPoint[]; onPick: (ip: string) => void }) {
  const el = useRef<HTMLDivElement>(null);
  const layer = useRef<L.LayerGroup | null>(null);
  const pick = useRef(onPick);
  pick.current = onPick;

  useEffect(() => {
    const map = L.map(el.current!, { worldCopyJump: true }).setView([20, 0], 2);
    L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {
      maxZoom: 12,
      attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a>',
      // The app sends Referrer-Policy: no-referrer, and OSM refuses tile requests without a Referer.
      referrerPolicy: 'strict-origin-when-cross-origin',
    }).addTo(map);
    layer.current = L.layerGroup().addTo(map);
    return () => { map.remove(); layer.current = null; };
  }, []);

  useEffect(() => {
    const g = layer.current;
    if (!g) return;
    g.clearLayers();
    const css = getComputedStyle(document.documentElement);
    for (const p of points) {
      const n = p.failures + p.accepted;
      // Red = attack only; amber = at least one accepted login from this IP (the one worth a look).
      const color = css.getPropertyValue(p.accepted ? '--warn' : '--crit').trim();
      const tip = document.createElement('span'); // textContent, never HTML: the data is not ours to trust
      tip.textContent = `${p.ip} · ${[p.city, p.country].filter(Boolean).join(', ')} · ${p.failures} falhas, ${p.accepted} aceitas`;
      L.circleMarker(p.ll, { radius: Math.min(4 + Math.sqrt(n) * 2, 24), color, fillColor: color, fillOpacity: 0.45, weight: 1 })
        .bindTooltip(tip)
        .on('click', () => pick.current(p.ip))
        .addTo(g);
    }
  }, [points]);

  return <div ref={el} className="ipmap" role="region" aria-label="Mapa de localização dos IPs de origem" />;
}
