/**
 * Shared documentation-site types. These types describe the site's own
 * navigation and homepage data, and are rendered with Auto Type Table.
 */
export interface DocsNavItem {
  title: string;
  description: string;
  href: string;
}

export interface HomeCapability {
  title: string;
  description: string;
  href: string;
}

export interface ProtocolRow {
  protocol: string;
  layer: string;
  highlights: string;
  href: string;
}

export interface ExampleGroup {
  title: string;
  description: string;
  examples: string[];
  href: string;
}

export interface FooterLink {
  label: string;
  href: string;
  external?: boolean;
  mono?: boolean;
}

export interface FooterColumn {
  title: string;
  links: FooterLink[];
}
