using System.Diagnostics;

namespace Lynceus.Agent.Tests;

/// <summary>A test only Windows can answer: anywhere else it is shown as skipped, never as passed.</summary>
[AttributeUsage(AttributeTargets.Method)]
public sealed class WindowsFactAttribute : FactAttribute
{
    public WindowsFactAttribute()
    {
        if (!OperatingSystem.IsWindows())
        {
            Skip = "needs Windows";
        }
    }
}

internal static class TestLinks
{
    /// <summary>A folder link: a junction on Windows (no special right needed), a symbolic link elsewhere.</summary>
    public static void Folder(string link, string target)
    {
        if (!OperatingSystem.IsWindows())
        {
            Directory.CreateSymbolicLink(link, target);
            return;
        }

        var made = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{target}\"") { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true });
        made!.WaitForExit();
        Assert.Equal(0, made.ExitCode);
    }
}

internal static class TestPaths
{
    /// <summary>The repository's agent folder.</summary>
    public static string Agent { get; } = Find();

    private static string Find()
    {
        var folder = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(folder, "Lynceus.slnx")))
        {
            folder = Path.GetDirectoryName(folder) ?? throw new DirectoryNotFoundException("agent folder");
        }

        return folder;
    }
}
