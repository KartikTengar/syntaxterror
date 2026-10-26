"use client";

import * as React from "react";
import { cn } from "@/lib/utils";

interface TabsContextValue {
  value: string;
  onValueChange: (value: string) => void;
  orientation: "horizontal" | "vertical";
}

const TabsContext = React.createContext<TabsContextValue | null>(null);

function useTabsContext() {
  const context = React.useContext(TabsContext);
  if (!context) {
    throw new Error("Tabs components must be used within a TabsProvider");
  }
  return context;
}

interface TabsProps extends React.ComponentPropsWithoutRef<"div"> {
  value: string;
  onValueChange: (value: string) => void;
  defaultValue?: string;
  orientation?: "horizontal" | "vertical";
  children: React.ReactNode;
}

export const Tabs = React.forwardRef<HTMLDivElement, TabsProps>(
  (
    {
      className,
      value,
      onValueChange,
      children,
      orientation = "horizontal",
      ...props
    },
    ref,
  ) => (
    <TabsContext.Provider value={{ value, onValueChange, orientation }}>
      <div
        ref={ref}
        className={cn(
          "flex",
          orientation === "vertical" ? "flex-col" : "flex-row",
          className,
        )}
        data-orientation={orientation}
        {...props}
      >
        {children}
      </div>
    </TabsContext.Provider>
  ),
);
Tabs.displayName = "Tabs";

interface TabsListProps extends React.ComponentPropsWithoutRef<"div"> {
  "aria-label"?: string;
  children: React.ReactNode;
}

export const TabsList = React.forwardRef<HTMLDivElement, TabsListProps>(
  ({ className, children, ...props }, ref) => (
    <div
      ref={ref}
      className={cn(
        "inline-flex items-center justify-center",
        "bg-muted p-1 rounded-md",
        "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2",
        className,
      )}
      role="tablist"
      aria-label="tabs"
      {...props}
    >
      {children}
    </div>
  ),
);
TabsList.displayName = "TabsList";

interface TabsTriggerProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  value: string;
  disabled?: boolean;
}

export const TabsTrigger = React.forwardRef<
  HTMLButtonElement,
  TabsTriggerProps
>(({ className, value, disabled, children, ...props }, ref) => {
  const {
    value: parentValue,
    onValueChange,
    orientation = "horizontal",
  } = useTabsContext();

  return (
    <button
      ref={ref}
      className={cn(
        "inline-flex items-center justify-center whitespace-nowrap rounded-sm px-3 py-1.5 text-sm font-medium",
        "transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2",
        "disabled:pointer-events-none disabled:opacity-50",
        "data-[state=active]:bg-background data-[state=active]:text-foreground data-[state=active]:shadow-sm",
        "hover:not-[data-[state=active]]:bg-accent hover:not-[data-[state=active]]:text-accent-foreground",
        "data-[orientation=vertical]:w-full data-[orientation=vertical]:justify-start",
        className,
      )}
      role="tab"
      aria-selected={parentValue === value}
      aria-disabled={disabled}
      data-state={parentValue === value ? "active" : "inactive"}
      data-orientation={orientation}
      onClick={() => !disabled && onValueChange?.(value)}
      disabled={disabled}
      {...props}
    >
      {children}
    </button>
  );
});
TabsTrigger.displayName = "TabsTrigger";

interface TabsContentProps extends React.ComponentPropsWithoutRef<"div"> {
  value: string;
  forceMount?: boolean;
}

export const TabsContent = React.forwardRef<HTMLDivElement, TabsContentProps>(
  ({ className, value, forceMount, children, ...props }, ref) => {
    const { value: parentValue, orientation = "horizontal" } = useTabsContext();

    return (
      <div
        ref={ref}
        className={cn(
          "mt-2 ring-offset-background focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2",
          className,
        )}
        role="tabpanel"
        aria-labelledby={`tab-${value}`}
        data-state={parentValue === value ? "active" : "inactive"}
        data-orientation={orientation}
        hidden={parentValue !== value && !forceMount}
        {...props}
      >
        {forceMount || parentValue === value ? children : null}
      </div>
    );
  },
);
TabsContent.displayName = "TabsContent";
