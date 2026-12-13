/** Half sun above two lines, with the "PrepCast" wordmark. */
export function Logo({ light = false, size = 32 }: { light?: boolean; size?: number }) {
  return (
    <span className="inline-flex items-center gap-2.5">
      <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true">
        <path d="M6 17a10 10 0 0 1 20 0z" fill="#EE7A3A" />
        <rect x="5" y="20" width="22" height="2.4" rx="1.2" fill={light ? "#F6C46A" : "#123F36"} />
        <rect x="9" y="25" width="14" height="2.4" rx="1.2" fill={light ? "#F6C46A" : "#123F36"} />
      </svg>
      <span className={`font-serif text-xl font-bold ${light ? "text-cream" : "text-forest"}`}>
        PrepCast
      </span>
    </span>
  );
}
