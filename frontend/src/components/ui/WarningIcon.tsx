import { CircleAlert, TriangleAlert, type LucideProps } from 'lucide-react';

interface WarningIconProps extends LucideProps {
  variant?: 'circle' | 'triangle';
}

// The containing control or status text supplies the accessible warning label.
export default function WarningIcon({ variant = 'circle', ...props }: WarningIconProps) {
  const Icon = variant === 'triangle' ? TriangleAlert : CircleAlert;
  return <Icon aria-hidden="true" focusable="false" {...props} />;
}
