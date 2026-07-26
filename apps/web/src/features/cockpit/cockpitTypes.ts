export type Localizer = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;

export type QuickStartPrompt = {
  key: string;
  label: string;
  description: string;
  prompt: string;
};
