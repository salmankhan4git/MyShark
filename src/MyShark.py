from sys import argv, exit
from PyQt6.QtWidgets import QApplication, QStyleFactory

from tools.utils import goto
from tools.utils_gui import is_admin, npcap_exists, duplicate_myshark, repair_settings, migrate_settings_file
from tools.qtools import msg_box, Buttons, MsgIcon

from gui.main import MyShark

from assets import app_icon
from constants import *

import os

os.environ["QT_QPA_PLATFORM"] = "windows:darkmode=0"

if __name__ == "__main__":
    print(f"[DEBUG] is_admin() returned: {is_admin()}")
    app = QApplication(argv)
    app.setStyle(QStyleFactory.create('Fusion'))
    icon = MyShark.processIcon(app_icon)
    is_restarting = '--restarting' in argv

    # Raw packet scanning requires Administrator privileges on Windows.
    if not is_admin():
        msg_box(
            'MyShark',
            "MyShark needs to run as Administrator to scan devices correctly. "
            "Please right-click and select 'Run as administrator'.",
            MsgIcon.WARN,
            icon,
            Buttons.OK
        )

    # Check if Npcap is installed
    elif not npcap_exists():
        if msg_box('MyShark', 'Npcap is not installed\n\nClick OK to download',
                    MsgIcon.CRITICAL, icon, Buttons.OK | Buttons.CANCEL) == Buttons.OK:
            goto(NPCAP_URL)

    # Check if another MyShark process is running
    elif not is_restarting and duplicate_myshark():
        msg_box('MyShark', 'MyShark is already running!', MsgIcon.WARN, icon)
    
    # Run the GUI
    else:
        migrate_settings_file()
        repair_settings()
        GUI = MyShark()
        GUI.show()
        GUI.resizeEvent()
        GUI.scanner.init()
        GUI.killer.iface = GUI.scanner.iface
        GUI.sync_ip_forwarding_state()
        GUI.scanner.flush_arp()
        GUI.scanHard()
        GUI.UpdateThread_Starter()
        # Bring window to top on startup
        GUI.activateWindow()
        #GUI.scanner.print_report()
        exit(app.exec())