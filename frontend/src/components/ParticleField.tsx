import React, { useEffect, useRef } from 'react';

interface ParticleFieldProps {
  count?: number;
}

interface Particle {
  x: number;
  y: number;
  vx: number;
  vy: number;
  size: number;
  opacity: number;
  life: number;
  maxLife: number;
  color: string;
}

// Ember color palette
const EMBER_COLORS = [
  'rgba(255, 69,   0, ',   // OrangeRed
  'rgba(255, 107,  53, ',  // Ember orange
  'rgba(232, 25,  44, ',   // Crimson
  'rgba(255, 140,  0, ',   // Dark amber
  'rgba(255, 200, 120, ',  // Hot yellow-white
];

export const ParticleField: React.FC<ParticleFieldProps> = ({ count = 28 }) => {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const particlesRef = useRef<Particle[]>([]);
  const animFrameRef = useRef<number>(0);

  const spawnParticle = (width: number, height: number): Particle => {
    // Spawn from bottom — simulates rising embers
    const x = Math.random() * width;
    const y = height + 10;
    const color = EMBER_COLORS[Math.floor(Math.random() * EMBER_COLORS.length)];
    const maxLife = 140 + Math.random() * 180;
    return {
      x,
      y,
      vx: (Math.random() - 0.5) * 0.7,
      vy: -(0.4 + Math.random() * 0.9),
      size: 1.2 + Math.random() * 2.2,
      opacity: 0.5 + Math.random() * 0.5,
      life: 0,
      maxLife,
      color,
    };
  };

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    if (window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) return;

    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const resize = () => {
      canvas.width = window.innerWidth;
      canvas.height = window.innerHeight;
    };
    resize();
    window.addEventListener('resize', resize, { passive: true });

    const resetParticle = (p: Particle, width: number, height: number) => {
      p.x = Math.random() * width;
      p.y = height + 10;
      p.vx = (Math.random() - 0.5) * 0.7;
      p.vy = -(0.4 + Math.random() * 0.9);
      p.size = 1.2 + Math.random() * 2.2;
      p.opacity = 0.5 + Math.random() * 0.5;
      p.life = 0;
      p.maxLife = 140 + Math.random() * 180;
      p.color = EMBER_COLORS[Math.floor(Math.random() * EMBER_COLORS.length)];
    };

    particlesRef.current = Array.from({ length: count }, () => {
      const p = spawnParticle(canvas.width, canvas.height);
      p.y = Math.random() * canvas.height;
      p.life = Math.random() * p.maxLife * 0.7;
      return p;
    });

    let running = true;

    const draw = () => {
      if (!running) return;
      if (!document.hidden) {
        ctx.clearRect(0, 0, canvas.width, canvas.height);

        const particles = particlesRef.current;
        for (let i = 0; i < particles.length; i++) {
          const p = particles[i];
          const progress = p.life / p.maxLife;
          const alpha = Math.max(0, p.opacity * (1 - progress) * (progress < 0.1 ? progress * 10 : 1));
          const r = p.size * (1 - progress * 0.5);

          // Soft outer glow + crisp ember core without per-frame gradient/object allocations
          ctx.fillStyle = `${p.color}${(alpha * 0.22).toFixed(3)})`;
          ctx.beginPath();
          ctx.arc(p.x, p.y, r * 2.4, 0, Math.PI * 2);
          ctx.fill();

          ctx.fillStyle = `${p.color}${alpha.toFixed(3)})`;
          ctx.beginPath();
          ctx.arc(p.x, p.y, r, 0, Math.PI * 2);
          ctx.fill();

          p.x += p.vx + Math.sin(p.life * 0.05) * 0.3;
          p.y += p.vy;
          p.life += 1;

          if (p.life >= p.maxLife || p.y < -20) {
            resetParticle(p, canvas.width, canvas.height);
          }
        }
      }

      animFrameRef.current = requestAnimationFrame(draw);
    };

    animFrameRef.current = requestAnimationFrame(draw);

    return () => {
      running = false;
      cancelAnimationFrame(animFrameRef.current);
      window.removeEventListener('resize', resize);
    };
  }, [count]);

  return (
    <canvas
      ref={canvasRef}
      style={{
        position: 'fixed',
        inset: 0,
        zIndex: 0,
        pointerEvents: 'none',
        opacity: 0.55,
      }}
      aria-hidden="true"
    />
  );
};
