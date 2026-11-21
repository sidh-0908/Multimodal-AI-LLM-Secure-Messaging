import { getInitials } from '@/utils/format';

interface AvatarProps {
  name?: string;
  id?: string;
  size?: 'xs' | 'sm' | 'md' | 'lg' | 'xl';
  className?: string;
}

const sizeClasses = {
  xs: 'w-6 h-6 text-[10px]',
  sm: 'w-8 h-8 text-xs',
  md: 'w-10 h-10 text-sm',
  lg: 'w-12 h-12 text-base',
  xl: 'w-16 h-16 text-xl',
};

const colorPalette = [
  'bg-teal-600/80 text-white',
  'bg-blue-600/80 text-white',
  'bg-emerald-600/80 text-white',
  'bg-cyan-600/80 text-white',
  'bg-indigo-600/80 text-white',
  'bg-rose-600/80 text-white',
  'bg-amber-600/80 text-white',
];

function getColor(id?: string): string {
  if (!id) return colorPalette[0];
  let hash = 0;
  for (let i = 0; i < id.length; i++) hash = id.charCodeAt(i) + ((hash << 5) - hash);
  return colorPalette[Math.abs(hash) % colorPalette.length];
}

export default function Avatar({ name, id, size = 'md', className = '' }: AvatarProps) {
  const initials = getInitials(name || id || '?');
  return (
    <div className={`${sizeClasses[size]} ${getColor(id || name)} rounded-full flex items-center justify-center font-semibold shrink-0 ${className}`}>
      {initials}
    </div>
  );
}
