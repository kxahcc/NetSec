import {
  useRef,
  useState,
  type CSSProperties,
  type KeyboardEvent,
  type PointerEvent,
} from "react";

type ResizePanelOptions = {
  minHeight?: number;
  maxHeight?: number;
  step?: number;
};

type ResizeDrag = {
  startY: number;
  startHeight: number;
  pointerId: number;
};

type ResizeHandleBehaviorProps = {
  resized?: boolean;
  onPointerDown: (event: PointerEvent<HTMLDivElement>) => void;
  onPointerMove: (event: PointerEvent<HTMLDivElement>) => void;
  onPointerUp: (event: PointerEvent<HTMLDivElement>) => void;
  onPointerCancel: (event: PointerEvent<HTMLDivElement>) => void;
  onKeyDown: (event: KeyboardEvent<HTMLDivElement>) => void;
  onDoubleClick: () => void;
};

export type ResizeHandleProps = ResizeHandleBehaviorProps & { label: string };

export function useResizablePanel({
  minHeight = 360,
  maxHeight = 1600,
  step = 32,
}: ResizePanelOptions = {}): {
  panelStyle: CSSProperties | undefined;
  handleProps: ResizeHandleBehaviorProps;
  resized: boolean;
} {
  const [height, setHeight] = useState<number | undefined>(undefined);
  const drag = useRef<ResizeDrag | null>(null);

  const clamp = (value: number) => {
    const viewportLimit =
      typeof window === "undefined"
        ? maxHeight
        : Math.max(maxHeight, Math.round(window.innerHeight * 1.75));
    return Math.min(Math.max(Math.round(value), minHeight), viewportLimit);
  };

  return {
    panelStyle: height === undefined ? undefined : { height },
    resized: height !== undefined,
    handleProps: {
      resized: height !== undefined,
      onPointerDown: (event) => {
        if (event.pointerType === "mouse" && event.button !== 0) return;
        const panel = event.currentTarget.closest<HTMLElement>(".r3-resizable-panel");
        const startHeight =
          height ?? Math.round(panel?.getBoundingClientRect().height ?? minHeight);
        drag.current = {
          startY: event.clientY,
          startHeight: Math.max(startHeight, minHeight),
          pointerId: event.pointerId,
        };
        event.preventDefault();
        event.currentTarget.setPointerCapture?.(event.pointerId);
      },
      onPointerMove: (event) => {
        const current = drag.current;
        if (!current || current.pointerId !== event.pointerId) return;
        setHeight(clamp(current.startHeight + event.clientY - current.startY));
      },
      onPointerUp: (event) => {
        const current = drag.current;
        if (!current || current.pointerId !== event.pointerId) return;
        if (event.currentTarget.hasPointerCapture?.(event.pointerId)) {
          event.currentTarget.releasePointerCapture(event.pointerId);
        }
        drag.current = null;
      },
      onPointerCancel: (event) => {
        if (drag.current?.pointerId !== event.pointerId) return;
        drag.current = null;
      },
      onKeyDown: (event) => {
        if (event.key === "ArrowUp" || event.key === "ArrowDown") {
          event.preventDefault();
          const panel = event.currentTarget.closest<HTMLElement>(".r3-resizable-panel");
          const current =
            height ?? Math.round(panel?.getBoundingClientRect().height ?? minHeight);
          const delta = event.key === "ArrowUp" ? -step : step;
          setHeight(clamp(current + delta));
        } else if (event.key === "Home") {
          event.preventDefault();
          setHeight(undefined);
        }
      },
      onDoubleClick: () => setHeight(undefined),
    },
  };
}

export function ResizeHandle({ label, resized = false, ...props }: ResizeHandleProps) {
  return (
    <div
      className={`r3-resize-handle${resized ? " is-resized" : ""}`}
      role="separator"
      aria-orientation="horizontal"
      aria-label={label}
      title={label}
      tabIndex={0}
      {...props}
    >
      <span aria-hidden="true" />
    </div>
  );
}
