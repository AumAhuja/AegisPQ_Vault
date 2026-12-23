import React, { useEffect, useRef } from 'react';

interface Particle {
  x: number;
  y: number;
  r: number;
  vx: number;
  vy: number;
  alpha: number;
  alphaDir: number;
  hue: 'peach' | 'violet' | 'white';
}

/**
 * Full-viewport ambient quantum particle & cosmic-violet nebula backdrop.
 */
export function LiveQuantumBackdrop() {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let animId = 0;
    let width = (canvas.width = window.innerWidth);
    let height = (canvas.height = window.innerHeight);

    const handleResize = () => {
      if (!canvas) return;
      width = canvas.width = window.innerWidth;
      height = canvas.height = window.innerHeight;
    };
    window.addEventListener('resize', handleResize);

    const count = Math.min(75, Math.max(35, Math.floor((width * height) / 22000)));
    const particles: Particle[] = Array.from({ length: count }, (_, i) => ({
      x: Math.random() * width,
      y: Math.random() * height,
      r: 0.7 + Math.random() * 1.8,
      vx: (Math.random() - 0.5) * 0.18,
      vy: -0.12 - Math.random() * 0.25,
      alpha: 0.15 + Math.random() * 0.65,
      alphaDir: Math.random() > 0.5 ? 1 : -1,
      hue: i % 5 === 0 ? 'peach' : i % 2 === 0 ? 'violet' : 'white',
    }));

    const render = () => {
      ctx.clearRect(0, 0, width, height);

      for (const p of particles) {
        p.x += p.vx;
        p.y += p.vy;
        p.alpha += p.alphaDir * 0.005;
        if (p.alpha >= 0.85 || p.alpha <= 0.12) p.alphaDir *= -1;
        if (p.y < -10) {
          p.y = height + 10;
          p.x = Math.random() * width;
        }
        if (p.x < -10) p.x = width + 10;
        if (p.x > width + 10) p.x = -10;

        ctx.beginPath();
        ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
        if (p.hue === 'peach') {
          ctx.fillStyle = `rgba(245, 184, 149, ${p.alpha})`;
        } else if (p.hue === 'violet') {
          ctx.fillStyle = `rgba(176, 118, 255, ${p.alpha})`;
        } else {
          ctx.fillStyle = `rgba(235, 228, 255, ${p.alpha * 0.85})`;
        }
        ctx.fill();
      }

      animId = requestAnimationFrame(render);
    };

    animId = requestAnimationFrame(render);
    return () => {
      cancelAnimationFrame(animId);
      window.removeEventListener('resize', handleResize);
    };
  }, []);

  return (
    <div className="fixed inset-0 pointer-events-none overflow-hidden z-0" aria-hidden="true">
      {/* Deep rich cosmic-violet gradient base (never flat black) */}
      <div
        className="absolute inset-0"
        style={{
          background:
            'radial-gradient(ellipse 90% 70% at 72% 45%, #1F113B 0%, #120B26 42%, #0A0716 78%, #070510 100%)',
        }}
      />

      {/* Slowly breathing ambient nebula blobs */}
      <div
        className="absolute -top-24 -left-24 w-[520px] h-[520px] rounded-full blur-[120px] opacity-35 animate-aurora-slow"
        style={{ background: 'radial-gradient(circle, rgba(139,70,242,0.55), transparent 70%)' }}
      />
      <div
        className="absolute top-[12%] right-[6%] w-[620px] h-[620px] rounded-full blur-[130px] opacity-45 animate-aurora-reverse"
        style={{
          background:
            'radial-gradient(circle, rgba(188,108,247,0.48) 0%, rgba(243,181,145,0.22) 50%, transparent 72%)',
        }}
      />
      <div
        className="absolute bottom-[-140px] right-[18%] w-[560px] h-[340px] rounded-full blur-[110px] opacity-40 animate-pulse-slow"
        style={{
          background:
            'radial-gradient(ellipse at center, rgba(245,184,149,0.42), rgba(139,70,242,0.22) 55%, transparent 75%)',
        }}
      />

      {/* Live drifting particle field */}
      <canvas ref={canvasRef} className="absolute inset-0 w-full h-full opacity-90" />
    </div>
  );
}
