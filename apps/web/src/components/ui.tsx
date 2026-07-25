import type { ReactNode } from "react";
import { Select } from "antd";
import { TranslationOutlined } from "@ant-design/icons";

import { useI18n, type Locale } from "../i18n";

export function Badge({ children, tone = "neutral" }: { children: ReactNode; tone?: string }) {
  return <span className={`badge ${tone}`}>{children}</span>;
}

export function Panel({
  id,
  title,
  eyebrow,
  span = "span-6",
  className = "",
  children,
}: {
  id?: string;
  title: string;
  eyebrow?: string;
  span?: "span-4" | "span-5" | "span-6" | "span-7" | "span-8" | "span-12";
  className?: string;
  children: ReactNode;
}) {
  return (
    <section id={id} className={`panel ${span} ${className}`.trim()}>
      <div className="panel-head">
        <div>
          {eyebrow ? <p className="eyebrow">{eyebrow}</p> : null}
          <h2>{title}</h2>
        </div>
      </div>
      {children}
    </section>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="empty">{children}</p>;
}

export function LanguageSelector() {
  const { locale, setLocale, t } = useI18n();
  return (
    <Select
      variant="filled"
      size="middle"
      className="language-select"
      prefix={<TranslationOutlined aria-hidden />}
      value={locale}
      aria-label={t("language.label")}
      title={t("language.label")}
      popupMatchSelectWidth={false}
      onChange={(value) => setLocale(value as Locale)}
      options={[
        { value: "zh-CN", label: t("language.zh") },
        { value: "en-US", label: t("language.en") },
      ]}
    />
  );
}
