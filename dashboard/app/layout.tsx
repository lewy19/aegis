import "./globals.css";
export const metadata = { title: "Aegis private dashboard", description: "Private Aegis status and controls" };
export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="en"><body>{children}</body></html>;
}
