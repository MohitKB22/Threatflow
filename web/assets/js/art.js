// Static decorative SVG artwork (trusted, generated here — no user data).

function waves(w, h, count, baseY, amp, color, opacityStep = 0.08) {
  let out = "";
  for (let i = 0; i < count; i++) {
    const y = baseY + i * 7;
    const a = amp + i * 2.2;
    const ph = i * 18;
    out += `<path d="M-20 ${y} C ${w * 0.25} ${y - a}, ${w * 0.45} ${y + a}, ${w * 0.7} ${y - a * 0.4} S ${w + 40} ${y + a * 0.6}, ${w + 40} ${y}" transform="translate(${-ph % 30} 0)" fill="none" stroke="${color}" stroke-opacity="${(0.55 - i * opacityStep).toFixed(2)}" stroke-width="1.2"/>`;
  }
  return out;
}

const SHIELD = "M50 6 L86 20 V48 C86 72 70 88 50 96 C30 88 14 72 14 48 V20 Z";

export function shieldLock(size = 1, { glow = true } = {}) {
  return `
  <svg viewBox="0 0 100 104" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
    <defs>
      <linearGradient id="shF${size}" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0" stop-color="#2a7dff" stop-opacity=".55"/>
        <stop offset="1" stop-color="#0a2a6a" stop-opacity=".25"/>
      </linearGradient>
      <linearGradient id="shS${size}" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0" stop-color="#7fe3ff"/><stop offset="1" stop-color="#2f86ff"/>
      </linearGradient>
      <filter id="shG${size}" x="-40%" y="-40%" width="180%" height="180%"><feGaussianBlur stdDeviation="${glow ? 4 : 0}"/></filter>
    </defs>
    ${glow ? `<path d="${SHIELD}" fill="none" stroke="#3aa8ff" stroke-width="5" filter="url(#shG${size})" opacity=".8"/>` : ""}
    <path d="${SHIELD}" fill="url(#shF${size})" stroke="url(#shS${size})" stroke-width="2.4" stroke-linejoin="round"/>
    <path d="M50 14 L78 25 V48 C78 67 66 80 50 87 C34 80 22 67 22 48 V25 Z" fill="none" stroke="#7fd8ff" stroke-opacity=".35" stroke-width="1"/>
    <rect x="37" y="46" width="26" height="21" rx="4" fill="#9fe6ff" fill-opacity=".9"/>
    <path d="M42 46 V39 a8 8 0 0 1 16 0 V46" fill="none" stroke="#9fe6ff" stroke-width="3.2" stroke-linecap="round"/>
    <circle cx="50" cy="55" r="2.6" fill="#0b2a66"/><rect x="48.9" y="56" width="2.2" height="6" rx="1" fill="#0b2a66"/>
  </svg>`;
}

export function heroArt() {
  return `
  <svg viewBox="0 0 160 160" xmlns="http://www.w3.org/2000/svg" aria-hidden="true" style="width:100%;height:100%;overflow:visible">
    <defs>
      <radialGradient id="heroGlow" cx="50%" cy="50%" r="50%">
        <stop offset="0" stop-color="#2f86ff" stop-opacity=".45"/><stop offset="1" stop-color="#2f86ff" stop-opacity="0"/>
      </radialGradient>
    </defs>
    <circle cx="80" cy="78" r="78" fill="url(#heroGlow)"/>
    <g stroke="#3aa8ff" stroke-opacity=".35" stroke-width="1" fill="none">
      <path d="M6 70 H40 L48 62 H58"/><path d="M154 70 H120 L112 62 H102"/>
      <path d="M10 96 H44 L52 104 H60"/><path d="M150 96 H116 L108 104 H100"/>
      <circle cx="6" cy="70" r="2" fill="#3aa8ff"/><circle cx="154" cy="70" r="2" fill="#3aa8ff"/>
      <circle cx="10" cy="96" r="2" fill="#3aa8ff"/><circle cx="150" cy="96" r="2" fill="#3aa8ff"/>
    </g>
    <g transform="translate(36 24) scale(0.88)">${shieldLock(2).replace(/^\s*<svg[^>]*>|<\/svg>\s*$/g, "")}</g>
  </svg>`;
}

export function sidebarArt() {
  const w = 220, hgt = 210;
  return `
  <svg viewBox="0 0 ${w} ${hgt}" xmlns="http://www.w3.org/2000/svg" aria-hidden="true" preserveAspectRatio="xMidYMax slice">
    <defs>
      <radialGradient id="sbGlow" cx="45%" cy="55%" r="55%">
        <stop offset="0" stop-color="#1f6fe8" stop-opacity=".45"/><stop offset="1" stop-color="#1f6fe8" stop-opacity="0"/>
      </radialGradient>
    </defs>
    <rect width="${w}" height="${hgt}" fill="url(#sbGlow)"/>
    ${waves(w, hgt, 9, 120, 16, "#2f86ff")}
    <g transform="translate(50 52) scale(1.05)">${shieldLock(3).replace(/^\s*<svg[^>]*>|<\/svg>\s*$/g, "")}</g>
  </svg>`;
}

export function postureWaves(color = "#2fd38c") {
  const w = 360, hgt = 110;
  return `<svg class="posture-waves" viewBox="0 0 ${w} ${hgt}" preserveAspectRatio="none" aria-hidden="true">
    ${waves(w, hgt, 7, 52, 18, color, 0.07)}
  </svg>`;
}
