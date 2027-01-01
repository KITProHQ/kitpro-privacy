export default function KitproMark({ size = 32 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 36 36"
      fill="none"
      aria-hidden="true"
    >
      <rect
        x="1.5"
        y="1.5"
        width="33"
        height="33"
        rx="2"
        fill="var(--ink)"
        stroke="var(--rule-strong)"
        strokeWidth="1.5"
      />
      <path d="M9 9H13.5V27H9V9Z" fill="var(--paper)" />
      <path
        d="M15.5 18L24.5 9H28.5L19.5 18L28.5 27H24.5L15.5 18Z"
        fill="var(--accent-mark)"
      />
      <rect x="24" y="9" width="4" height="4" fill="var(--warning-mark)" />
    </svg>
  );
}
