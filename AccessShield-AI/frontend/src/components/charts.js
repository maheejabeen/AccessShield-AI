import {
  ArcElement, BarElement, CategoryScale, Chart as ChartJS, Filler, Legend, LinearScale, LineElement, PointElement, Tooltip,
} from 'chart.js';

ChartJS.register(ArcElement, BarElement, CategoryScale, LinearScale, LineElement, PointElement, Tooltip, Legend, Filler);
ChartJS.defaults.color = '#94a3b8';
ChartJS.defaults.borderColor = 'rgba(42,74,128,0.35)';
ChartJS.defaults.font.family = 'Inter, system-ui, sans-serif';
ChartJS.defaults.font.size = 11;
ChartJS.defaults.plugins.legend.labels.boxWidth = 10;
ChartJS.defaults.plugins.legend.labels.boxHeight = 10;
ChartJS.defaults.plugins.tooltip.backgroundColor = '#0d1a33';
ChartJS.defaults.plugins.tooltip.borderColor = '#2a4a80';
ChartJS.defaults.plugins.tooltip.borderWidth = 1;
ChartJS.defaults.maintainAspectRatio = false;

export const PALETTE = {
  success: '#34d399',
  failed: '#f5b544',
  blocked: '#ef4444',
  threats: '#a78bfa',
  blue: '#5aa2ff',
};
