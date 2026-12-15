import React, { useId } from "react";

export interface ClayIconProps {
  size?: number;
  className?: string;
}

export const ShieldCheckIcon: React.FC<ClayIconProps> = ({ size = 28, className }) => {
  const uid = useId().replace(/:/g, "");
  return (
    <svg width={size} height={size} viewBox="0 0 40 40" className={className} fill="none">
      <defs>
        <linearGradient id={`sh_bg_${uid}`} x1="6" y1="4" x2="34" y2="36" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#A78BFA" />
          <stop offset="50%" stopColor="#7C5CFA" />
          <stop offset="100%" stopColor="#5B21B6" />
        </linearGradient>
        <linearGradient id={`sh_chk_${uid}`} x1="13" y1="14" x2="27" y2="26" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#A7F3D0" />
          <stop offset="55%" stopColor="#34D399" />
          <stop offset="100%" stopColor="#059669" />
        </linearGradient>
        <filter id={`sh_flt_${uid}`} x="-15%" y="-10%" width="130%" height="135%">
          <feDropShadow dx="0" dy="3" stdDeviation="2.2" floodColor="#5B21B6" floodOpacity="0.28" />
        </filter>
      </defs>
      <g filter={`url(#sh_flt_${uid})`}>
        <path
          d="M20 3.8L7.5 8.8v9.8c0 8.5 5.4 15.8 12.5 17.6 7.1-1.8 12.5-9.1 12.5-17.6V8.8L20 3.8z"
          fill={`url(#sh_bg_${uid})`}
        />
        <path
          d="M9.8 10.6c2.5-1.2 6.4-2.7 10.2-4.2 1.8-.6 4.2.5 6.4 1.3-3.8-.5-7.4.9-11.2 3.1-2.5 1.5-4.3 4.2-4.8 7.5-.4-2.8-.7-5.8-.6-7.7z"
          fill="#FFFFFF"
          opacity="0.35"
        />
        <rect x="11.5" y="13.5" width="17" height="13" rx="6.5" fill="#FFFFFF" opacity="0.18" />
        <path
          d="M14.2 20.4l3.9 3.9 7.8-7.8"
          stroke={`url(#sh_chk_${uid})`}
          strokeWidth="3.6"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
        <path
          d="M14.2 20.1l3.7 3.7"
          stroke="#FFFFFF"
          strokeOpacity="0.35"
          strokeWidth="1.2"
          strokeLinecap="round"
        />
      </g>
    </svg>
  );
};

export const DnsGlobeIcon: React.FC<ClayIconProps> = ({ size = 28, className }) => {
  const uid = useId().replace(/:/g, "");
  return (
    <svg width={size} height={size} viewBox="0 0 40 40" className={className} fill="none">
      <defs>
        <radialGradient id={`gl_rad_${uid}`} cx="32%" cy="28%" r="72%">
          <stop offset="0%" stopColor="#A5F3FC" />
          <stop offset="50%" stopColor="#38BDF8" />
          <stop offset="100%" stopColor="#0284C7" />
        </radialGradient>
        <linearGradient id={`gl_ring_${uid}`} x1="5" y1="26" x2="35" y2="14" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#99F6E4" />
          <stop offset="55%" stopColor="#2DD4BF" />
          <stop offset="100%" stopColor="#6366F1" />
        </linearGradient>
        <filter id={`gl_flt_${uid}`} x="-15%" y="-15%" width="130%" height="135%">
          <feDropShadow dx="0" dy="3" stdDeviation="2.2" floodColor="#0284C7" floodOpacity="0.28" />
        </filter>
      </defs>
      <g filter={`url(#gl_flt_${uid})`}>
        <circle cx="20" cy="20" r="13.2" fill={`url(#gl_rad_${uid})`} />
        <ellipse cx="15" cy="13.5" rx="5.4" ry="3.1" transform="rotate(-24 15 13.5)" fill="#FFFFFF" opacity="0.35" />
        <path
          d="M7.8 20.2h24.4M20 7.2c-4 3.5-6 8-6 12.8s2 9.3 6 12.8M20 7.2c4 3.5 6 8 6 12.8s-2 9.3-6 12.8"
          stroke="#E0F2FE"
          strokeOpacity="0.55"
          strokeWidth="1.8"
          strokeLinecap="round"
        />
        <ellipse
          cx="20"
          cy="20"
          rx="16.5"
          ry="6"
          transform="rotate(-22 20 20)"
          stroke={`url(#gl_ring_${uid})`}
          strokeWidth="3"
          strokeLinecap="round"
        />
      </g>
    </svg>
  );
};

export const PadlockIcon: React.FC<ClayIconProps> = ({ size = 28, className }) => {
  const uid = useId().replace(/:/g, "");
  return (
    <svg width={size} height={size} viewBox="0 0 40 40" className={className} fill="none">
      <defs>
        <linearGradient id={`lk_sh_${uid}`} x1="12" y1="5" x2="28" y2="18" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#DDD6FE" />
          <stop offset="55%" stopColor="#8B5CF6" />
          <stop offset="100%" stopColor="#5B21B6" />
        </linearGradient>
        <linearGradient id={`lk_bd_${uid}`} x1="8" y1="16" x2="32" y2="36" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#FDE68A" />
          <stop offset="50%" stopColor="#FBBF24" />
          <stop offset="100%" stopColor="#D97706" />
        </linearGradient>
        <filter id={`lk_flt_${uid}`} x="-15%" y="-10%" width="130%" height="135%">
          <feDropShadow dx="0" dy="3" stdDeviation="2.2" floodColor="#B45309" floodOpacity="0.25" />
        </filter>
      </defs>
      <g filter={`url(#lk_flt_${uid})`}>
        <path
          d="M13 18v-4.8c0-4 3.1-7.2 7-7.2s7 3.2 7 7.2V18"
          stroke={`url(#lk_sh_${uid})`}
          strokeWidth="4.4"
          strokeLinecap="round"
        />
        <rect x="8.2" y="16.5" width="23.6" height="18.2" rx="7.2" fill={`url(#lk_bd_${uid})`} />
        <path
          d="M11 19.5c2.2-1.2 6.8-1.4 10.5-1.2-4.2.5-7.6 1.7-9.6 4.4-.5-1.2-.9-2.2-.9-3.2z"
          fill="#FFFFFF"
          opacity="0.35"
        />
        <circle cx="20" cy="24.2" r="2.6" fill="#78350F" />
        <rect x="18.7" y="25.2" width="2.6" height="4.8" rx="1.3" fill="#78350F" />
      </g>
    </svg>
  );
};

export const CurfewMoonIcon: React.FC<ClayIconProps> = ({ size = 28, className }) => {
  const uid = useId().replace(/:/g, "");
  return (
    <svg width={size} height={size} viewBox="0 0 40 40" className={className} fill="none">
      <defs>
        <linearGradient id={`mn_gd_${uid}`} x1="7" y1="5" x2="32" y2="35" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#A5B4FC" />
          <stop offset="50%" stopColor="#6366F1" />
          <stop offset="100%" stopColor="#4338CA" />
        </linearGradient>
        <radialGradient id={`mn_st_${uid}`} cx="35%" cy="35%" r="70%">
          <stop offset="0%" stopColor="#FEF08A" />
          <stop offset="100%" stopColor="#F59E0B" />
        </radialGradient>
        <filter id={`mn_flt_${uid}`} x="-15%" y="-15%" width="130%" height="135%">
          <feDropShadow dx="0" dy="3" stdDeviation="2.2" floodColor="#4338CA" floodOpacity="0.28" />
        </filter>
      </defs>
      <g filter={`url(#mn_flt_${uid})`}>
        <path
          d="M27.8 25.8A12.4 12.4 0 0 1 14.2 8.2a12.8 12.8 0 1 0 17.6 17.6c-1.3.3-2.6.3-4 0z"
          fill={`url(#mn_gd_${uid})`}
          strokeLinejoin="round"
        />
        <path
          d="M11.6 12.2c-.9 2.2-1.1 5.1-.5 7.4.2-2.6 1-5 2.4-7.1-.7-.2-1.3-.3-1.9-.3z"
          fill="#FFFFFF"
          opacity="0.35"
        />
        <path
          d="M28.5 7.2l1.4 3.1 3.3.5-2.4 2.3.6 3.3-2.9-1.6-2.9 1.6.6-3.3-2.4-2.3 3.3-.5 1.4-3.1z"
          fill={`url(#mn_st_${uid})`}
          strokeLinejoin="round"
        />
      </g>
    </svg>
  );
};

export const FirewallFlameIcon: React.FC<ClayIconProps> = ({ size = 28, className }) => {
  const uid = useId().replace(/:/g, "");
  return (
    <svg width={size} height={size} viewBox="0 0 40 40" className={className} fill="none">
      <defs>
        <linearGradient id={`fw_out_${uid}`} x1="9" y1="4" x2="31" y2="36" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#FDA4AF" />
          <stop offset="50%" stopColor="#FB7185" />
          <stop offset="100%" stopColor="#E11D48" />
        </linearGradient>
        <linearGradient id={`fw_in_${uid}`} x1="15" y1="16" x2="25" y2="33" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#FEF08A" />
          <stop offset="55%" stopColor="#FBBF24" />
          <stop offset="100%" stopColor="#F59E0B" />
        </linearGradient>
        <filter id={`fw_flt_${uid}`} x="-15%" y="-10%" width="130%" height="135%">
          <feDropShadow dx="0" dy="3" stdDeviation="2.2" floodColor="#E11D48" floodOpacity="0.28" />
        </filter>
      </defs>
      <g filter={`url(#fw_flt_${uid})`}>
        <path
          d="M21.2 4.5c1.5 4.8-1.4 7.7-4 10.2-2.6 2.5-4.7 4.9-4.7 9.1 0 5.6 4.1 10.4 9.5 10.4 5.9 0 10.2-4.6 10.2-10.7 0-5.4-3.2-10-6.2-13.2-1.4 2.3-3.1 2.9-4.8-5.8z"
          fill={`url(#fw_out_${uid})`}
          strokeLinejoin="round"
        />
        <path
          d="M15.4 18.2c-1.3 2.1-1.7 4.6-1.1 7.2.4-2.3 1.2-4.3 2.5-6.1-.5-.5-.9-.8-1.4-1.1z"
          fill="#FFFFFF"
          opacity="0.35"
        />
        <path
          d="M21.3 18.5c2 2.4 3.4 4.8 3.4 7.5 0 2.9-2 5.2-4.6 5.2-2.5 0-4.4-2.1-4.4-4.7 0-2.6 1.7-4.5 3.6-6.2.8-.7 1.4-1.2 2-1.8z"
          fill={`url(#fw_in_${uid})`}
        />
      </g>
    </svg>
  );
};

export const BrowserShieldIcon: React.FC<ClayIconProps> = ({ size = 28, className }) => {
  const uid = useId().replace(/:/g, "");
  return (
    <svg width={size} height={size} viewBox="0 0 40 40" className={className} fill="none">
      <defs>
        <linearGradient id={`br_win_${uid}`} x1="5" y1="6" x2="35" y2="33" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#99F6E4" />
          <stop offset="50%" stopColor="#2DD4BF" />
          <stop offset="100%" stopColor="#0D9488" />
        </linearGradient>
        <linearGradient id={`br_sh_${uid}`} x1="17" y1="16" x2="31" y2="33" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#C4B5FD" />
          <stop offset="55%" stopColor="#7C5CFA" />
          <stop offset="100%" stopColor="#5B21B6" />
        </linearGradient>
        <filter id={`br_flt_${uid}`} x="-15%" y="-10%" width="130%" height="135%">
          <feDropShadow dx="0" dy="3" stdDeviation="2.2" floodColor="#0D9488" floodOpacity="0.26" />
        </filter>
      </defs>
      <g filter={`url(#br_flt_${uid})`}>
        <rect x="4.5" y="7" width="31" height="24" rx="7" fill={`url(#br_win_${uid})`} />
        <path
          d="M7 10c4-1.2 10-1.4 16-1.2-6 .4-11 1.4-15 3.6-.5-.7-1-1.6-1-2.4z"
          fill="#FFFFFF"
          opacity="0.35"
        />
        <rect x="4.5" y="13.2" width="31" height="2" fill="#FFFFFF" fillOpacity="0.38" />
        <circle cx="9.2" cy="10.2" r="1.3" fill="#FFFFFF" />
        <circle cx="13" cy="10.2" r="1.3" fill="#FFFFFF" fillOpacity="0.8" />
        <path
          d="M25.5 16.5l-7 2.8v5.5c0 4.6 3 8.6 7 9.8 4-1.2 7-5.2 7-9.8v-5.5l-7-2.8z"
          fill={`url(#br_sh_${uid})`}
          stroke="#FFFFFF"
          strokeWidth="1.4"
          strokeLinejoin="round"
        />
        <path
          d="M22.7 24.8l2 2 4-4"
          stroke="#FFFFFF"
          strokeWidth="2.1"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </g>
    </svg>
  );
};

export const WhitelistHeartIcon: React.FC<ClayIconProps> = ({ size = 28, className }) => {
  const uid = useId().replace(/:/g, "");
  return (
    <svg width={size} height={size} viewBox="0 0 40 40" className={className} fill="none">
      <defs>
        <linearGradient id={`wh_bg_${uid}`} x1="5" y1="6" x2="35" y2="35" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#6EE7B7" />
          <stop offset="50%" stopColor="#10B981" />
          <stop offset="100%" stopColor="#047857" />
        </linearGradient>
        <filter id={`wh_flt_${uid}`} x="-15%" y="-10%" width="130%" height="135%">
          <feDropShadow dx="0" dy="3" stdDeviation="2.2" floodColor="#047857" floodOpacity="0.28" />
        </filter>
      </defs>
      <g filter={`url(#wh_flt_${uid})`}>
        <rect x="5" y="5" width="30" height="30" rx="10" fill={`url(#wh_bg_${uid})`} />
        <path
          d="M8 9.2c3.5-1.5 9-1.9 14-1.4-5.2.6-9.5 1.8-13 4.8-.5-1.2-1-2.3-1-3.4z"
          fill="#FFFFFF"
          opacity="0.35"
        />
        <path
          d="M20 29.2s-8.2-5.1-8.2-11c0-3 2.3-5.2 5-5.2 1.5 0 2.7.7 3.2 1.8.5-1.1 1.7-1.8 3.2-1.8 2.7 0 5 2.2 5 5.2 0 5.9-8.2 11-8.2 11z"
          fill="#FFFFFF"
          fillOpacity="0.92"
        />
      </g>
    </svg>
  );
};

export const AlertBellIcon: React.FC<ClayIconProps> = ({ size = 24, className }) => {
  const uid = useId().replace(/:/g, "");
  return (
    <svg width={size} height={size} viewBox="0 0 40 40" className={className} fill="none">
      <defs>
        <linearGradient id={`bl_gd_${uid}`} x1="9" y1="5" x2="31" y2="33" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#DDD6FE" />
          <stop offset="50%" stopColor="#A78BFA" />
          <stop offset="100%" stopColor="#7C5CFA" />
        </linearGradient>
        <linearGradient id={`bl_cl_${uid}`} x1="16" y1="28" x2="24" y2="35" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#FDE68A" />
          <stop offset="100%" stopColor="#F59E0B" />
        </linearGradient>
        <filter id={`bl_flt_${uid}`} x="-15%" y="-10%" width="130%" height="135%">
          <feDropShadow dx="0" dy="2.5" stdDeviation="2" floodColor="#7C5CFA" floodOpacity="0.28" />
        </filter>
      </defs>
      <g filter={`url(#bl_flt_${uid})`}>
        <circle cx="20" cy="31.5" r="3.4" fill={`url(#bl_cl_${uid})`} />
        <path
          d="M20 6.2c-5.4 0-9.6 4.2-9.6 9.6v5.8l-2.6 4.4c-.6 1 .1 2.2 1.3 2.2h21.8c1.2 0 1.9-1.2 1.3-2.2l-2.6-4.4v-5.8c0-5.4-4.2-9.6-9.6-9.6z"
          fill={`url(#bl_gd_${uid})`}
          strokeLinejoin="round"
        />
        <path
          d="M12.5 14.5c.6-3.1 2.7-5.4 5.8-6.2-2.2 1.6-3.5 3.9-3.9 7-.7-.2-1.3-.5-1.9-.8z"
          fill="#FFFFFF"
          opacity="0.35"
        />
      </g>
    </svg>
  );
};

export const SunClayIcon: React.FC<ClayIconProps> = ({ size = 18, className }) => {
  const uid = useId().replace(/:/g, "");
  return (
    <svg width={size} height={size} viewBox="0 0 36 36" className={className} fill="none">
      <defs>
        <radialGradient id={`sn_rd_${uid}`} cx="35%" cy="32%" r="68%">
          <stop offset="0%" stopColor="#FEF08A" />
          <stop offset="55%" stopColor="#FBBF24" />
          <stop offset="100%" stopColor="#F59E0B" />
        </radialGradient>
      </defs>
      <circle cx="18" cy="18" r="8.2" fill={`url(#sn_rd_${uid})`} />
      <ellipse cx="15" cy="14.5" rx="3" ry="1.8" transform="rotate(-25 15 14.5)" fill="#FFFFFF" opacity="0.4" />
      <g stroke="#FBBF24" strokeWidth="2.8" strokeLinecap="round">
        <path d="M18 3.5v3M18 29.5v3M3.5 18h3M29.5 18h3M7.7 7.7l2.2 2.2M26.1 26.1l2.2 2.2M28.3 7.7l-2.2 2.2M9.9 26.1l-2.2 2.2" />
      </g>
    </svg>
  );
};

export const MoonClayIcon: React.FC<ClayIconProps> = ({ size = 18, className }) => {
  const uid = useId().replace(/:/g, "");
  return (
    <svg width={size} height={size} viewBox="0 0 36 36" className={className} fill="none">
      <defs>
        <linearGradient id={`mc_gd_${uid}`} x1="7" y1="6" x2="29" y2="30" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#C4B5FD" />
          <stop offset="55%" stopColor="#818CF8" />
          <stop offset="100%" stopColor="#4F46E5" />
        </linearGradient>
      </defs>
      <path
        d="M25.5 23.5A10.8 10.8 0 0 1 13.5 7.5a11.2 11.2 0 1 0 15.5 15.5c-1.1.4-2.3.5-3.5.5z"
        fill={`url(#mc_gd_${uid})`}
      />
      <path d="M10.8 11.2c-.8 2.1-.9 4.5-.3 6.5.2-2.2.8-4.2 2-5.9-.5-.3-1.1-.5-1.7-.6z" fill="#FFFFFF" opacity="0.35" />
    </svg>
  );
};

export const SocialIcon: React.FC<ClayIconProps> = ({ size = 26, className }) => {
  const uid = useId().replace(/:/g, "");
  return (
    <svg width={size} height={size} viewBox="0 0 40 40" className={className} fill="none">
      <defs>
        <linearGradient id={`soc_${uid}`} x1="5" y1="5" x2="35" y2="35" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#F9A8D4" />
          <stop offset="50%" stopColor="#EC4899" />
          <stop offset="100%" stopColor="#BE185D" />
        </linearGradient>
      </defs>
      <rect x="4.5" y="4.5" width="31" height="31" rx="11" fill={`url(#soc_${uid})`} />
      <path d="M8 9c4-1.5 10-1.8 15-1.2-5 .6-9.5 1.8-13 4.8-.8-1-1.5-2.3-2-3.6z" fill="#FFFFFF" opacity="0.35" />
      <circle cx="15" cy="17.5" r="3.4" fill="#FFFFFF" />
      <circle cx="25.2" cy="16" r="2.7" fill="#FFFFFF" fillOpacity="0.88" />
      <path d="M9.8 27.8c.5-3.4 3-5.2 5.4-5.2s4.9 1.8 5.4 5.2H9.8z" fill="#FFFFFF" />
      <path d="M21.2 27.8c.4-2.6 2.2-4 4-4s3.6 1.4 4 4h-8z" fill="#FFFFFF" fillOpacity="0.88" />
    </svg>
  );
};

export const SearchIcon: React.FC<ClayIconProps> = ({ size = 26, className }) => {
  const uid = useId().replace(/:/g, "");
  return (
    <svg width={size} height={size} viewBox="0 0 40 40" className={className} fill="none">
      <defs>
        <linearGradient id={`sr_${uid}`} x1="5" y1="5" x2="35" y2="35" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#7DD3FC" />
          <stop offset="55%" stopColor="#0EA5E9" />
          <stop offset="100%" stopColor="#0369A1" />
        </linearGradient>
      </defs>
      <rect x="4.5" y="4.5" width="31" height="31" rx="11" fill={`url(#sr_${uid})`} />
      <path d="M8 9c4-1.5 10-1.8 15-1.2-5 .6-9.5 1.8-13 4.8-.8-1-1.5-2.3-2-3.6z" fill="#FFFFFF" opacity="0.35" />
      <circle cx="18.2" cy="18.2" r="6.4" stroke="#FFFFFF" strokeWidth="3.2" />
      <path d="M23 23l5.6 5.6" stroke="#FFFFFF" strokeWidth="3.4" strokeLinecap="round" />
    </svg>
  );
};

export const VideoIcon: React.FC<ClayIconProps> = ({ size = 26, className }) => {
  const uid = useId().replace(/:/g, "");
  return (
    <svg width={size} height={size} viewBox="0 0 40 40" className={className} fill="none">
      <defs>
        <linearGradient id={`vd_${uid}`} x1="5" y1="5" x2="35" y2="35" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#FDA4AF" />
          <stop offset="50%" stopColor="#F43F5E" />
          <stop offset="100%" stopColor="#BE123C" />
        </linearGradient>
      </defs>
      <rect x="4.5" y="4.5" width="31" height="31" rx="11" fill={`url(#vd_${uid})`} />
      <path d="M8 9c4-1.5 10-1.8 15-1.2-5 .6-9.5 1.8-13 4.8-.8-1-1.5-2.3-2-3.6z" fill="#FFFFFF" opacity="0.35" />
      <path d="M16 14.2c0-1 1.1-1.6 2-1.1l9.5 5.8c.9.5.9 1.7 0 2.2L18 26.9c-.9.5-2-.1-2-1.1V14.2z" fill="#FFFFFF" />
    </svg>
  );
};

export const StreamingIcon: React.FC<ClayIconProps> = ({ size = 26, className }) => {
  const uid = useId().replace(/:/g, "");
  return (
    <svg width={size} height={size} viewBox="0 0 40 40" className={className} fill="none">
      <defs>
        <linearGradient id={`st_${uid}`} x1="5" y1="5" x2="35" y2="35" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#FDBA74" />
          <stop offset="50%" stopColor="#F97316" />
          <stop offset="100%" stopColor="#C2410C" />
        </linearGradient>
      </defs>
      <rect x="4.5" y="4.5" width="31" height="31" rx="11" fill={`url(#st_${uid})`} />
      <path d="M8 9c4-1.5 10-1.8 15-1.2-5 .6-9.5 1.8-13 4.8-.8-1-1.5-2.3-2-3.6z" fill="#FFFFFF" opacity="0.35" />
      <circle cx="20" cy="24.5" r="2.6" fill="#FFFFFF" />
      <path d="M14.5 20.5a7.8 7.8 0 0 1 11 0M11 16.5a12.8 12.8 0 0 1 18 0" stroke="#FFFFFF" strokeWidth="2.6" strokeLinecap="round" />
    </svg>
  );
};

export const GamingIcon: React.FC<ClayIconProps> = ({ size = 26, className }) => {
  const uid = useId().replace(/:/g, "");
  return (
    <svg width={size} height={size} viewBox="0 0 40 40" className={className} fill="none">
      <defs>
        <linearGradient id={`gm_${uid}`} x1="5" y1="5" x2="35" y2="35" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#C4B5FD" />
          <stop offset="50%" stopColor="#8B5CF6" />
          <stop offset="100%" stopColor="#5B21B6" />
        </linearGradient>
      </defs>
      <rect x="4.5" y="4.5" width="31" height="31" rx="11" fill={`url(#gm_${uid})`} />
      <path d="M8 9c4-1.5 10-1.8 15-1.2-5 .6-9.5 1.8-13 4.8-.8-1-1.5-2.3-2-3.6z" fill="#FFFFFF" opacity="0.35" />
      <rect x="10.5" y="15.2" width="19" height="10.5" rx="5.2" fill="#FFFFFF" />
      <path d="M15.2 18.2v4.4M13 20.4h4.4" stroke="#7C5CFA" strokeWidth="2.1" strokeLinecap="round" />
      <circle cx="24" cy="19.2" r="1.2" fill="#F43F5E" />
      <circle cx="26.2" cy="21.4" r="1.2" fill="#10B981" />
    </svg>
  );
};

export const CustomIcon: React.FC<ClayIconProps> = ({ size = 26, className }) => {
  const uid = useId().replace(/:/g, "");
  return (
    <svg width={size} height={size} viewBox="0 0 40 40" className={className} fill="none">
      <defs>
        <linearGradient id={`cu_${uid}`} x1="5" y1="5" x2="35" y2="35" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#99F6E4" />
          <stop offset="55%" stopColor="#14B8A6" />
          <stop offset="100%" stopColor="#0F766E" />
        </linearGradient>
      </defs>
      <rect x="4.5" y="4.5" width="31" height="31" rx="11" fill={`url(#cu_${uid})`} />
      <path d="M8 9c4-1.5 10-1.8 15-1.2-5 .6-9.5 1.8-13 4.8-.8-1-1.5-2.3-2-3.6z" fill="#FFFFFF" opacity="0.35" />
      <rect x="12" y="13" width="16" height="3.2" rx="1.6" fill="#FFFFFF" />
      <rect x="12" y="18.4" width="12" height="3.2" rx="1.6" fill="#FFFFFF" />
      <rect x="12" y="23.8" width="16" height="3.2" rx="1.6" fill="#FFFFFF" />
    </svg>
  );
};

export const AddNewIcon: React.FC<ClayIconProps> = ({ size = 26, className }) => {
  const uid = useId().replace(/:/g, "");
  return (
    <svg width={size} height={size} viewBox="0 0 40 40" className={className} fill="none">
      <defs>
        <linearGradient id={`ad_${uid}`} x1="8" y1="8" x2="32" y2="32" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#A78BFA" />
          <stop offset="100%" stopColor="#7C5CFA" />
        </linearGradient>
      </defs>
      <rect
        x="5"
        y="5"
        width="30"
        height="30"
        rx="10"
        stroke={`url(#ad_${uid})`}
        strokeWidth="2.4"
        strokeDasharray="4.5 3.5"
        fill="rgba(124, 92, 250, 0.08)"
      />
      <path d="M20 13.5v13M13.5 20h13" stroke={`url(#ad_${uid})`} strokeWidth="3.2" strokeLinecap="round" />
    </svg>
  );
};

export const AnalyticsChartIcon: React.FC<ClayIconProps> = ({ size = 24, className }) => {
  const uid = useId().replace(/:/g, "");
  return (
    <svg width={size} height={size} viewBox="0 0 40 40" className={className} fill="none">
      <defs>
        <linearGradient id={`an_${uid}`} x1="5" y1="6" x2="35" y2="34" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#67E8F9" />
          <stop offset="50%" stopColor="#6366F1" />
          <stop offset="100%" stopColor="#9333EA" />
        </linearGradient>
      </defs>
      <rect x="5" y="5" width="30" height="30" rx="10" fill={`url(#an_${uid})`} />
      <path d="M8 9c4-1.5 10-1.8 15-1.2-5 .6-9.5 1.8-13 4.8-.8-1-1.5-2.3-2-3.6z" fill="#FFFFFF" opacity="0.35" />
      <path
        d="M11.5 25.5c3-5.2 5.2-6.2 7.5-3.2 2.4 3 4.8-7.5 9.5-9"
        stroke="#FFFFFF"
        strokeWidth="3"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <circle cx="28.5" cy="13.3" r="2.2" fill="#2DD4BF" stroke="#FFFFFF" strokeWidth="1.2" />
    </svg>
  );
};

export const SettingsGearIcon: React.FC<ClayIconProps> = ({ size = 24, className }) => {
  const uid = useId().replace(/:/g, "");
  return (
    <svg width={size} height={size} viewBox="0 0 40 40" className={className} fill="none">
      <defs>
        <linearGradient id={`sg_${uid}`} x1="6" y1="6" x2="34" y2="34" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#CBD5E1" />
          <stop offset="55%" stopColor="#64748B" />
          <stop offset="100%" stopColor="#334155" />
        </linearGradient>
      </defs>
      <path
        d="M17 5.5h6l1 3.6c1 .3 1.9.7 2.8 1.2l3.3-1.8 4.2 4.2-1.8 3.3c.5.9.9 1.8 1.2 2.8l3.6 1v6l-3.6 1c-.3 1-.7 1.9-1.2 2.8l1.8 3.3-4.2 4.2-3.3-1.8c-.9.5-1.8.9-2.8 1.2l-1 3.6h-6l-1-3.6c-1-.3-1.9-.7-2.8-1.2l-3.3 1.8-4.2-4.2 1.8-3.3c-.5-.9-.9-1.8-1.2-2.8l-3.6-1v-6l3.6-1c.3-1 .7-1.9 1.2-2.8l-1.8-3.3 4.2-4.2 3.3 1.8c.9-.5 1.8-.9 2.8-1.2l1-3.6z"
        fill={`url(#sg_${uid})`}
        strokeLinejoin="round"
      />
      <path d="M12 11c2.8-2 6.8-3.1 10.5-2.6-3.8.6-7 2-9.3 4.5-.5-.6-.9-1.2-1.2-1.9z" fill="#FFFFFF" opacity="0.35" />
      <circle cx="20" cy="20" r="5.5" fill="#FFFFFF" fillOpacity="0.92" />
    </svg>
  );
};


export const TimerClayIcon: React.FC<ClayIconProps> = ({ size = 28, className }) => {
  const uid = useId().replace(/:/g, "");
  return (
    <svg width={size} height={size} viewBox="0 0 40 40" className={className} fill="none">
      <defs>
        <radialGradient id={`tm_bg_${uid}`} cx="32%" cy="28%" r="72%">
          <stop offset="0%" stopColor="#FDE68A" />
          <stop offset="50%" stopColor="#FB7185" />
          <stop offset="100%" stopColor="#E11D48" />
        </radialGradient>
        <filter id={`tm_flt_${uid}`} x="-15%" y="-12%" width="130%" height="135%">
          <feDropShadow dx="0" dy="3" stdDeviation="2.2" floodColor="#E11D48" floodOpacity="0.28" />
        </filter>
      </defs>
      <g filter={`url(#tm_flt_${uid})`}>
        <rect x="16" y="4.2" width="8" height="3.2" rx="1.6" fill="#A855F7" />
        <circle cx="20" cy="21.5" r="13" fill={`url(#tm_bg_${uid})`} />
        <ellipse cx="15" cy="15" rx="5" ry="2.8" transform="rotate(-24 15 15)" fill="#FFFFFF" opacity="0.35" />
        <circle cx="20" cy="21.5" r="9" fill="#FFFFFF" fillOpacity="0.22" />
        <path d="M20 15.5v6.2l4.2 2.4" stroke="#FFFFFF" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
      </g>
    </svg>
  );
};


export const TrashShieldIcon: React.FC<ClayIconProps> = ({ size = 28, className }) => {
  const uid = useId().replace(/:/g, "");
  return (
    <svg width={size} height={size} viewBox="0 0 40 40" className={className} fill="none">
      <defs>
        <linearGradient id={`tr_bg_${uid}`} x1="6" y1="4" x2="34" y2="36" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#FDA4AF" />
          <stop offset="50%" stopColor="#FB7185" />
          <stop offset="100%" stopColor="#E11D48" />
        </linearGradient>
        <filter id={`tr_flt_${uid}`} x="-15%" y="-12%" width="130%" height="135%">
          <feDropShadow dx="0" dy="3" stdDeviation="2.2" floodColor="#E11D48" floodOpacity="0.28" />
        </filter>
      </defs>
      <g filter={`url(#tr_flt_${uid})`}>
        <rect x="6" y="6" width="28" height="28" rx="9" fill={`url(#tr_bg_${uid})`} />
        <path d="M9 10c4-1.4 9-1.6 14-1.1-4.5.5-8.5 1.7-12 4.3-.8-1-1.5-2.1-2-3.2z" fill="#FFFFFF" opacity="0.35" />
        <path d="M13 15.5h14M16.5 15.5V13.5a1 1 0 0 1 1-1h5a1 1 0 0 1 1 1v2M15 18.5l1 9a1.5 1.5 0 0 0 1.5 1.3h5A1.5 1.5 0 0 0 24 27.5l1-9" stroke="#FFFFFF" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" />
      </g>
    </svg>
  );
};
