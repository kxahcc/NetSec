import { Children, isValidElement, type ReactNode } from "react";
import { Col, Row } from "antd";

/**
 * Responsive Ant Design form grid.
 *
 * Settings pages previously mixed CSS Grid with Ant Form's own label/control
 * layout.  Wrapping each field in Ant Design Row/Col keeps labels, controls,
 * validation help and responsive wrapping on one component system.
 */
export function SettingsFormGrid({
  children,
  columns = 2,
}: {
  children: ReactNode;
  columns?: 1 | 2;
}) {
  const desktopSpan = columns === 1 ? 24 : 12;
  return (
    <Row className="settings-form-grid" gutter={[14, 0]} align="top">
      {Children.map(children, (child) => {
        if (child === null || child === undefined || child === false) return null;
        const className = isValidElement<{ className?: string }>(child)
          ? String(child.props.className || "")
          : "";
        const fullWidth = className.split(/\s+/).includes("span-field");
        return (
          <Col xs={24} lg={fullWidth ? 24 : desktopSpan}>
            {child}
          </Col>
        );
      })}
    </Row>
  );
}
