import React from 'react';

export function AegisLogo({ className = 'w-8 h-8' }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 40 40"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <defs>
        <linearGradient id="aegisPrismGrad" x1="6" y1="4" x2="34" y2="36" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#F5B895" />
          <stop offset="50%" stopColor="#C874EC" />
          <stop offset="100%" stopColor="#7C3AED" />
        </linearGradient>
        <linearGradient id="aegisInnerGrad" x1="20" y1="10" x2="20" y2="33" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#FFFFFF" stopOpacity="0.95" />
          <stop offset="100%" stopColor="#C49BFF" stopOpacity="0.7" />
        </linearGradient>
      </defs>
      <path
        d="M20 3L35 33.5C35.4 34.3 34.8 35.2 33.9 35.2H26.4C25.8 35.2 25.3 34.8 25 34.3L20 23.6L15 34.3C14.7 34.8 14.2 35.2 13.6 35.2H6.1C5.2 35.2 4.6 34.3 5 33.5L20 3Z"
        fill="url(#aegisPrismGrad)"
      />
      <path
        d="M20 12.5L24.8 23.2H15.2L20 12.5Z"
        fill="#06050B"
      />
      <path
        d="M20 3L27.5 18.2L20 23.6L12.5 18.2L20 3Z"
        fill="url(#aegisInnerGrad)"
        fillOpacity="0.28"
      />
    </svg>
  );
}
