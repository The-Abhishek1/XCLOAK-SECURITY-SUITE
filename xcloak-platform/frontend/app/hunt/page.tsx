'use client';

import { useEffect } from 'react';
import { useRouter } from 'next/navigation';

export default function HuntRedirectPage() {
  const router = useRouter();
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const q = params.get('q') || params.get('query') || '';
    router.replace(q ? `/hunt-workbench?q=${encodeURIComponent(q)}` : '/hunt-workbench');
  }, [router]);
  return null;
}
