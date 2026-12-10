# Third-Party Notices & Licenses

`Instancium.Scrubber` is a zero-dependency `.NET 10` library. The shipped NuGet package has **no third-party runtime dependencies** outside the .NET Base Class Library (BCL).

Below is the list of runtime platform and development/testing components used in this repository.

## 1. Runtime Platform

| Component | License | Usage |
| --- | --- | --- |
| [.NET Base Class Library (BCL)](https://github.com/dotnet/runtime) | MIT | Standard `.NET 10` runtime APIs (`System.Text.Json`, `System.Text.RegularExpressions`). |

## 2. Testing Libraries (Not Shipped in NuGet Package)

| Component | License | Source / Notes |
| --- | --- | --- |
| [xUnit v3](https://github.com/xunit/xunit) (`xunit.v3.mtp-off`, `xunit.runner.visualstudio`) | Apache 2.0 | Primary unit testing framework for `Instancium.Scrubber.Tests`. |
| [Microsoft.NET.Test.Sdk](https://github.com/microsoft/vstest) | MIT | .NET test host and runner integration for `Instancium.Scrubber.Tests`. |

## License Texts and Acknowledgements

### .NET Foundation & Microsoft Libraries
The .NET runtime and `Microsoft.NET.Test.Sdk` are licensed under the MIT License by the .NET Foundation and Microsoft Corporation.

### xUnit
`xUnit` is licensed under the Apache License, Version 2.0.