import { HomeLayout } from 'fumadocs-ui/layouts/home';
import { Provider, type ProviderProps } from '@/components/provider';
import { baseOptions } from '@/lib/layout.shared';

/** The React shell for non-docs pages (provides navbar, search, and theme toggle). */
export function Home({ children, ...props }: ProviderProps) {
  return (
    <Provider {...props}>
      <HomeLayout {...baseOptions()} className="flex-1">
        {children}
      </HomeLayout>
    </Provider>
  );
}
