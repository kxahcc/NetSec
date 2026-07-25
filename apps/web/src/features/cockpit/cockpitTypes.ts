export type Localizer = (zh: string, en: string) => string;

export type QuickStartPrompt = {
  key: string;
  label: string;
  description: string;
  prompt: string;
};
