import { Fragment } from "react";

/** Let an IP address wrap at its separators without changing what copies. */
export function IpAddress({ value }: { value: string }) {
  return value.split(/(:+|\.)/).map((part, index) => (
    <Fragment key={index}>
      {part}
      {index % 2 === 1 ? <wbr /> : null}
    </Fragment>
  ));
}
