import { useEffect, useRef } from 'react';
import L from 'leaflet';
import 'leaflet/dist/leaflet.css';

export type GeoPoint = { ip: string; failures: number; accepted: number; ll: [number, number]; country: string; city: string };

// `focus` (the IP filter) centers the map on that IP and opens its tooltip, when it has a location.
export function IpMap({ points, focus, onPick }: { points: GeoPoint[]; focus: string; onPick: (ip: string) => void }) {
  const el = useRef<HTMLDivElement>(null);
  const mapRef = useRef<L.Map | null>(null);
  const layer = useRef<L.LayerGroup | null>(null);
  const flown = useRef(''); // fly once per focus, not on every data refresh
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
    mapRef.current = map;
    return () => { map.remove(); mapRef.current = layer.current = null; flown.current = ''; };
  }, []);

  useEffect(() => {
    const g = layer.current, map = mapRef.current;
    if (!g || !map) return;
    g.clearLayers();
    const css = getComputedStyle(document.documentElement);
    for (const p of points) {
      const n = p.failures + p.accepted;
      // Red = attack only; amber = at least one accepted login from this IP (the one worth a look).
      const color = css.getPropertyValue(p.accepted ? '--warn' : '--crit').trim();
      const tip = document.createElement('span'); // textContent, never HTML: the data is not ours to trust
      tip.textContent = `${p.ip} · ${[p.city, p.country].filter(Boolean).join(', ')} · ${p.failures} falhas, ${p.accepted} aceitas`;
      const hit = p.ip === focus;
      const m = L.circleMarker(p.ll, { radius: Math.min(4 + Math.sqrt(n) * 2, 24), color, fillColor: color, fillOpacity: 0.45, weight: hit ? 3 : 1 })
        .bindTooltip(tip)
        .on('click', () => pick.current(p.ip))
        .addTo(g);
      if (hit) {
        m.openTooltip();
        if (flown.current !== focus) { map.flyTo(p.ll, Math.max(map.getZoom(), 5)); flown.current = focus; }
      }
    }
    if (!points.some((p) => p.ip === focus)) flown.current = ''; // so picking the same IP again flies again
  }, [points, focus]);

  return <div ref={el} className="ipmap" role="region" aria-label="Mapa de localização dos IPs de origem" />;
}
