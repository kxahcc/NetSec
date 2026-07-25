import type { ReactNode } from "react";

import { LanguageProvider } from "../i18n";
import { ProductProviders } from "../product/providers";

export function AppProviders({ children }: { children: ReactNode }) {
  return (
    <LanguageProvider>
      <ProductProviders>{children}</ProductProviders>
    </LanguageProvider>
  );
}
